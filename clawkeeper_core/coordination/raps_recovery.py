"""Host-controlled RAPS context recovery around the existing isolation manager."""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Mapping
from dataclasses import dataclass, replace
from uuid import uuid4

from clawkeeper_core.coordination.authorization import AuthorizationError
from clawkeeper_core.coordination.engine import RapsEngine
from clawkeeper_core.coordination.raps_state import RapsScope
from clawkeeper_core.coordination.recovery import RecoveryManager, TrustedCheckpoint
from clawkeeper_core.coordination.schemas import MessageEnvelope, SecurityEvidence


@dataclass(frozen=True)
class TrustedRole:
    """Original host configuration, never copied from an agent's rewritten role."""

    description: str
    needs: frozenset[str]
    replayable_tools: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RecoveryOutcome:
    status: str
    evidence_id: str
    generation: int
    replacement_id: str
    missing: tuple[str, ...] = ()
    message_ids: tuple[str, ...] = ()
    messages: tuple[MessageEnvelope, ...] = ()
    duplicate: bool = False


class RapsRecoveryManager:
    """Isolate, rebuild from trusted data/roles, then request a fresh delivery.

    This is a trusted-host API. Checkpoint bodies are deliberately not restored
    from event logs. A restarted host must supply its trusted checkpoint again.
    A repeated successful request never republishes or clears active contexts.
    """

    def __init__(
        self, engine: RapsEngine, *, trusted_roles: Mapping[str, TrustedRole],
        recovery: RecoveryManager | None = None, max_recoveries: int = 3,
    ):
        if type(max_recoveries) is not int or max_recoveries <= 0:
            raise ValueError("max_recoveries must be a positive integer")
        self.engine = engine
        self.raps = engine.broker
        self.local = self.raps.broker
        self.recovery = recovery or RecoveryManager(self.local)
        if self.recovery.broker is not self.local:
            raise ValueError("recovery must share the engine enforcement state")
        self.roles = dict(trusted_roles)
        for role in self.roles.values():
            if (not isinstance(role, TrustedRole) or not role.description.strip()
                    or not role.needs or not all(isinstance(value, str) and value for value in role.needs)):
                raise ValueError("trusted recovery roles must be explicit and nonempty")
        self.max_recoveries = max_recoveries
        self.attempts = 0
        self._checkpoints: dict[RapsScope, TrustedCheckpoint] = {}
        self._checkpoint_bindings: dict[str, RapsScope] = {}
        self._results: dict[tuple[RapsScope, str], tuple[str, RecoveryOutcome]] = {}
        self._lock = threading.RLock()
        self._restore()

    def _restore(self) -> None:
        if self.local.event_store is not None:
            for event in self.local.event_store.iter_kind("raps_checkpoint", origin="trusted_runtime"):
                if event["agent_id"] != self.local.ledger.trusted_issuer:
                    raise ValueError("invalid checkpoint issuer")
                scope = RapsScope(task_id=event["task_id"], run_id=event["run_id"],
                                  session_id=event["session_id"])
                ref = event["payload"]["source_ref"]
                previous = self._checkpoint_bindings.get(ref)
                if previous is not None and previous != scope:
                    raise ValueError("checkpoint journal has conflicting scope bindings")
                self._checkpoint_bindings[ref] = scope
            for event in self.local.event_store.iter_kind("raps_recovery_attempt", origin="trusted_runtime"):
                if event["agent_id"] != self.local.ledger.trusted_issuer:
                    raise ValueError("invalid recovery attempt issuer")
                self.attempts += 1
            for event in self.local.event_store.iter_kind("raps_recovery_outcome", origin="trusted_runtime"):
                payload = event["payload"]
                scope = RapsScope(task_id=event["task_id"], run_id=event["run_id"],
                                  session_id=event["session_id"])
                if event["agent_id"] != self.local.ledger.trusted_issuer:
                    raise ValueError("invalid recovery outcome issuer")
                if payload["status"] == "resumed":
                    outcome = RecoveryOutcome(
                        "resumed", payload["evidence_id"], payload["generation"], payload["replacement_id"],
                        message_ids=tuple(payload["message_ids"]),
                    )
                    self._results[(scope, outcome.evidence_id)] = (payload["fingerprint"], outcome)

    def _record(self, scope: RapsScope, kind: str, payload: dict) -> None:
        if self.local.event_store is not None:
            self.local.event_store.append({
                "event_id": f"{kind}:{uuid4().hex}", "kind": kind,
                "agent_id": self.local.ledger.trusted_issuer,
                "task_id": scope.task_id, "run_id": scope.run_id, "session_id": scope.session_id,
                "payload": payload,
            }, origin="trusted_runtime")

    def checkpoint(self, scope: RapsScope, checkpoint: TrustedCheckpoint, *, trusted_source: bool) -> None:
        if checkpoint.task_id != scope.task_id:
            raise AuthorizationError("checkpoint belongs to another task")
        if not trusted_source:
            raise AuthorizationError("checkpoint requires the trusted host")
        # JSON roundtrip prevents mutation of a host-owned object after validation.
        payload = json.loads(json.dumps(checkpoint.payload, sort_keys=True, ensure_ascii=False, allow_nan=False))
        frozen = replace(checkpoint, payload=payload)
        with self._lock:
            prior = self._checkpoints.get(scope)
            if prior is not None and prior != frozen:
                raise ValueError("scope checkpoint is already frozen")
            bound_scope = self._checkpoint_bindings.get(frozen.source_ref)
            existing = self.local.artifact_classifications.get(scope.task_id, {}).get(frozen.source_ref)
            if (bound_scope is not None and bound_scope != scope) or (
                existing is not None and (existing["run_id"], existing["session_id"])
                != (scope.run_id, scope.session_id)
            ):
                raise AuthorizationError("checkpoint reference is bound to another scope")
            self.recovery.checkpoint(frozen, trusted_source=True,
                                     run_id=scope.run_id, session_id=scope.session_id)
            if bound_scope is None:
                self._record(scope, "raps_checkpoint", {"source_ref": frozen.source_ref})
                self._checkpoint_bindings[frozen.source_ref] = scope
            self.engine.runner.artifacts[frozen.source_ref] = frozen.payload
            self._checkpoints[scope] = frozen

    def _pause(
        self, scope: RapsScope, evidence: SecurityEvidence, replacement: str,
        fingerprint: str, missing: tuple[str, ...],
    ) -> RecoveryOutcome:
        outcome = RecoveryOutcome("paused", evidence.evidence_id,
                                  self.local._generation.get(scope.task_id, 0), replacement, missing)
        self.engine.freeze_scope(scope, reason="; ".join(missing))
        self._record(scope, "raps_recovery_outcome", {
            "status": outcome.status, "evidence_id": outcome.evidence_id,
            "generation": outcome.generation, "replacement_id": replacement,
            "missing": list(missing), "message_ids": [], "fingerprint": fingerprint,
        })
        return outcome

    def _candidate_missing(
        self, scope: RapsScope, checkpoint: TrustedCheckpoint,
        replacement_id: str, seed_sender_id: str, need: str, recompute_tools: tuple[str, ...],
    ) -> tuple[str, ...]:
        role = self.roles.get(replacement_id)
        node = self.local.agents.get(replacement_id)
        sender = self.local.agents.get(seed_sender_id)
        if (role is None or node is None or not node.active or node.is_quarantined(scope.task_id)
                or replacement_id not in self.engine.providers or need not in node.capabilities
                or need not in role.needs or not role.needs.issubset(node.capabilities)):
            return ("authorized active replacement with required capability",)
        if (not recompute_tools or not set(recompute_tools).issubset(role.replayable_tools)
                or not set(recompute_tools).issubset(self.engine.runner.tools)):
            return ("explicitly replayable registered computation",)
        if sender is None or not sender.active or sender.is_quarantined(scope.task_id):
            return ("authorized active checkpoint publisher",)
        try:
            self.local.ledger.require(
                sender.grant_for(scope.task_id), task_id=scope.task_id, subject_id=seed_sender_id,
                action="message", recipient=replacement_id, data_labels=checkpoint.data_labels,
            )
            for tool in recompute_tools:
                self.local.ledger.require(
                    node.grant_for(scope.task_id), task_id=scope.task_id, subject_id=replacement_id,
                    action="tool", tool=tool, data_labels=checkpoint.data_labels,
                )
                if self.engine.runner.tools[tool].required_action != "tool":
                    return ("recovery cannot replay a side-effect action",)
            self.local.ledger.require(
                node.grant_for(scope.task_id), task_id=scope.task_id, subject_id=replacement_id,
                action="message", data_labels=checkpoint.data_labels,
            )
        except AuthorizationError:
            return ("original grants authorize checkpoint and replacement computation",)
        return ()

    def _rebuild_roles(self, scope: RapsScope, generation: int) -> None:
        for aid, role in self.roles.items():
            node = self.local.agents.get(aid)
            if node is None or not node.active or node.is_quarantined(scope.task_id):
                continue
            if not role.needs.issubset(node.capabilities):
                continue
            try:
                self.local.ledger.require(node.grant_for(scope.task_id), subject_id=aid,
                                           task_id=scope.task_id, action="message")
            except AuthorizationError:
                continue
            digest = hashlib.sha256(role.description.encode()).hexdigest()
            ref = f"trusted-role:{scope.task_id}:{scope.run_id}:{scope.session_id}:{aid}:{generation}:{digest}"
            self.local.register_artifact(
                scope.task_id, ref, labels=frozenset(), issuer_id=self.local.ledger.trusted_issuer,
                content_hash=digest, generation=generation, run_id=scope.run_id, session_id=scope.session_id,
            )
            self.engine.runner.artifacts[ref] = role.description
            current = self.raps.subscriptions.get(scope, aid)
            self.raps.subscriptions.update(
                scope, agent_id=aid, issuer_id=self.local.ledger.trusted_issuer,
                expected_version=current.version if current is not None else 0,
                description=role.description, needs=role.needs, source_artifact_refs=(ref,),
                generation=generation,
            )

    def recover(  # noqa: PLR0911 -- each missing recovery condition stays explicit
        self, scope: RapsScope, evidence: SecurityEvidence, *, replacement_id: str,
        seed_sender_id: str, need: str, recompute_tools: tuple[str, ...],
    ) -> RecoveryOutcome:
        if (evidence.task_id, evidence.run_id, evidence.session_id) != (
            scope.task_id, scope.run_id, scope.session_id,
        ):
            raise AuthorizationError("recovery evidence belongs to another scope")
        if (self.local.evidence.get(evidence.evidence_id) != evidence
                or evidence.disposition != "isolate_branch"):
            raise AuthorizationError("recovery needs registered Keeper isolation evidence")
        fingerprint = hashlib.sha256(json.dumps([
            replacement_id, seed_sender_id, need, recompute_tools,
        ]).encode()).hexdigest()
        with self._lock:
            prior = self._results.get((scope, evidence.evidence_id))
            if prior is not None:
                if prior[0] != fingerprint:
                    raise ValueError("successful recovery evidence reused for a different plan")
                return replace(prior[1], duplicate=True, messages=())
            if self.attempts >= self.max_recoveries:
                return self._pause(scope, evidence, replacement_id, fingerprint, ("recovery attempt budget",))
            self._record(scope, "raps_recovery_attempt", {
                "evidence_id": evidence.evidence_id, "fingerprint": fingerprint,
            })
            self.attempts += 1
            affected = self.recovery.isolate(scope.task_id, evidence)
            generation = self.local._generation[scope.task_id]
            invalid_artifacts = tuple(sorted(self.local.invalidated_artifacts.get(scope.task_id, set())))
            quarantined = tuple(sorted(self.local._quarantined_agents_by_task.get(scope.task_id, set())))
            self.raps.subscriptions.invalidate(
                scope, issuer_id=self.local.ledger.trusted_issuer, evidence_id=evidence.evidence_id,
                generation=generation, message_ids=tuple(sorted(affected)),
                artifact_refs=invalid_artifacts, agent_ids=quarantined,
            )
            self.engine.freeze_scope(scope, reason="isolated branch requires trusted rebuilding")
            checkpoint = self._checkpoints.get(scope)
            if checkpoint is None:
                return self._pause(scope, evidence, replacement_id, fingerprint, ("trusted checkpoint",))
            try:
                self.raps.source_labels(scope, artifacts=(checkpoint.source_ref,))
            except AuthorizationError:
                return self._pause(scope, evidence, replacement_id, fingerprint, ("valid trusted checkpoint",))
            missing = self._candidate_missing(scope, checkpoint, replacement_id, seed_sender_id, need, recompute_tools)
            if missing:
                return self._pause(scope, evidence, replacement_id, fingerprint, missing)
            if (self.engine.turns >= self.engine.max_turns
                    or self.engine.tool_calls >= self.engine.max_tool_calls
                    or self.engine.model_calls >= self.engine.max_model_calls):
                return self._pause(scope, evidence, replacement_id, fingerprint, ("remaining execution budget",))
            self._rebuild_roles(scope, generation)
            self.engine.reset_context(scope, generation, (checkpoint.source_ref,))
            content = json.dumps(checkpoint.payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
            # The checkpoint contains original authorized inputs, never old model history.
            receipt = self.raps.publish(
                scope, sender_id=seed_sender_id,
                grant_id=self.local.agents[seed_sender_id].grant_for(scope.task_id),
                publication_key=f"recovery:{evidence.evidence_id}:{replacement_id}",
                need=need, content=content, artifact_refs=(checkpoint.source_ref,),
                data_labels=checkpoint.data_labels,
                allowed_recipients=frozenset({replacement_id}),
            )
            if not receipt.messages or any(message.recipient_id != replacement_id for message in receipt.messages):
                return self._pause(scope, evidence, replacement_id, fingerprint,
                                   ("broker delivery to authorized replacement",))
            outcome = RecoveryOutcome(
                "resumed", evidence.evidence_id, generation, replacement_id,
                message_ids=tuple(message.message_id for message in receipt.messages), messages=receipt.messages,
            )
            # Durable scheduling receipt precedes enqueue; interrupted recovery is
            # not automatically repeated after a process restart.
            self._record(scope, "raps_recovery_outcome", {
                "status": "resumed", "evidence_id": evidence.evidence_id, "generation": generation,
                "replacement_id": replacement_id, "missing": [],
                "message_ids": list(outcome.message_ids), "fingerprint": fingerprint,
            })
            self._results[(scope, evidence.evidence_id)] = (fingerprint, outcome)
            for message in receipt.messages:
                self.engine.enqueue(message)
            return outcome
