"""Authorization-first local pub/sub and message broker."""

from __future__ import annotations

import hashlib
import json
import math
import threading
from collections.abc import Callable, Iterable
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from clawkeeper_core.adapters.base import make_event, run_guard_chain
from clawkeeper_core.coordination.authorization import AuthorizationError, GrantLedger
from clawkeeper_core.coordination.keeper import inspect_message
from clawkeeper_core.coordination.schemas import (
    ExecutionEvent,
    ExecutionPhase,
    MessageEnvelope,
    RouteDecision,
    SecurityEvidence,
)
from clawkeeper_core.event_store import EventStore

SHA256_HEX_LENGTH = 64


@dataclass(frozen=True)
class DeliverySelection:
    """Trusted policy snapshot; changes selection, never authorization or output gates.

    ``still_valid`` is a local, nonblocking state check called under the broker
    lock. Model work must have completed before constructing this object.
    """

    recipient_id: str
    still_valid: Callable[[], bool]


@dataclass
class AgentRegistration:
    agent_id: str
    capabilities: set[str]
    subscriptions: set[str] = field(default_factory=set)
    reputation: float = 0.5
    grant_id: str | None = None
    active: bool = True
    quarantined: bool = False
    task_grants: dict[str, str] = field(default_factory=dict)
    quarantined_tasks: set[str] = field(default_factory=set)

    def grant_for(self, task_id: str) -> str | None:
        return self.task_grants.get(task_id)

    def is_quarantined(self, task_id: str) -> bool:
        return self.quarantined or task_id in self.quarantined_tasks


class LocalBroker:
    """In-process broker. It is a trusted-host reference enforcement point."""

    def __init__(
        self, ledger: GrantLedger, *, max_hops: int = 12, max_deliveries: int = 64,
        max_route_attempts: int = 128, keeper_gate: bool = True,
        event_store: EventStore | None = None, keeper_timeout_s: float = 2.0,
    ):
        if (type(keeper_timeout_s) not in (int, float)
                or not math.isfinite(keeper_timeout_s) or keeper_timeout_s <= 0):
            raise ValueError("keeper_timeout_s must be finite and positive")
        self.ledger = ledger
        self.max_hops = max_hops
        self.max_deliveries = max_deliveries
        self.max_route_attempts = max_route_attempts
        self.keeper_gate = keeper_gate
        self.keeper_timeout_s = keeper_timeout_s
        self._event_store = event_store
        self.agents: dict[str, AgentRegistration] = {}
        self.routes: list[RouteDecision] = []
        self.events: list[ExecutionEvent] = []
        self.message_event_ids: dict[str, str] = {}
        self.messages: dict[str, MessageEnvelope] = {}
        self.evidence: dict[str, SecurityEvidence] = {}
        self.artifact_classifications: dict[str, dict[str, dict[str, object]]] = {}
        self._delivery_count: dict[str, int] = {}
        self._route_attempt_count: dict[str, int] = {}
        self._route_attempt_ids: dict[str, set[str]] = {}
        self._route_budget_decisions: dict[str, RouteDecision] = {}
        self._suppressed_route_attempts: dict[str, int] = {}
        self.invalidated_messages: set[str] = set()
        self.invalidated_artifacts: dict[str, set[str]] = {}
        self._quarantined_agents_by_task: dict[str, set[str]] = {}
        self._persisted_isolation_results: dict[tuple[str, str], set[str]] = {}
        self.attempted_artifacts: dict[str, tuple[str, ...]] = {}
        self.attempted_message_tasks: dict[str, str] = {}
        self.attempted_message_runs: dict[str, str] = {}
        self.attempted_message_sessions: dict[str, str | None] = {}
        self.attempted_message_senders: dict[str, str] = {}
        self._lock = threading.RLock()
        self._semantic_matcher: Callable[[str, set[str]], float] = lambda need, caps: float(need in caps)
        self._generation: dict[str, int] = {}
        self._delivery_fingerprints: dict[str, str | None] = {}
        self._idempotent_deliveries: dict[
            tuple[str, str, str, str], tuple[str | None, RouteDecision, MessageEnvelope]
        ] = {}
        self._restore_persisted_state()

    @property
    def event_store(self) -> EventStore | None:
        return self._event_store

    @event_store.setter
    def event_store(self, store: EventStore | None) -> None:
        # Stage every state container touched by recovery. A caller may catch a
        # failed attachment, so neither the previous store nor any live state
        # may be replaced by a partially restored snapshot.
        state_fields = (
            "artifact_classifications", "messages", "message_event_ids", "evidence",
            "attempted_artifacts", "attempted_message_tasks", "attempted_message_runs",
            "attempted_message_sessions", "attempted_message_senders", "_generation",
            "invalidated_messages", "invalidated_artifacts", "_quarantined_agents_by_task",
            "_persisted_isolation_results",
            "_delivery_count", "_route_attempt_count", "_route_attempt_ids",
            "_route_budget_decisions", "_delivery_fingerprints", "_idempotent_deliveries",
        )
        with self._lock:
            old_store = self._event_store
            old_state = {name: getattr(self, name) for name in state_fields}
            staged_state = deepcopy(old_state)
            for name, value in staged_state.items():
                setattr(self, name, value)
            self._event_store = store
            try:
                self._restore_persisted_state()
            except BaseException:
                self._event_store = old_store
                for name, value in old_state.items():
                    setattr(self, name, value)
                raise

    def _restore_persisted_state(self) -> None:
        if self._event_store is None:
            return
        if not all(callable(getattr(self._event_store, method, None))
                   for method in ("iter_kind", "snapshot_sequence", "append", "append_many")):
            raise TypeError("persistent coordination requires atomic writes and trusted snapshot recovery")
        snapshot = self._event_store.snapshot_sequence()
        for kind, restore in (
            ("artifact_classification", self._restore_artifacts),
            ("message_delivered", self._restore_messages),
            ("route_attempt", self._restore_route_attempts),
            ("proposed", self._restore_legacy_route_attempts),
            ("completed", self._restore_message_receipts),
            ("route_decision", self._restore_routes),
            ("security_evidence", self._restore_evidence),
            ("branch_isolated", self._restore_isolations),
        ):
            restore(self._event_store.iter_kind(
                kind, origin="trusted_runtime", up_to_sequence=snapshot,
            ))
        for message in self.messages.values():
            if message.idempotency_key and self._message_scope(message) not in self._idempotent_deliveries:
                raise ValueError("stored idempotent delivery has no accepted route decision")

    @staticmethod
    def _message_scope(message: MessageEnvelope) -> tuple[str, str, str, str]:
        if message.idempotency_key is None:
            raise ValueError("message has no idempotency key")
        return (message.task_id, message.run_id,
                message.session_id or f"{message.task_id}:{message.run_id}", message.idempotency_key)

    def _remember_route_attempt(self, task_id: str, event_id: str) -> None:
        attempts = self._route_attempt_ids.setdefault(task_id, set())
        attempts.add(event_id)
        self._route_attempt_count[task_id] = len(attempts)

    def _restore_route_attempts(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            if not all(isinstance(event.get(key), str) for key in ("event_id", "task_id", "run_id", "agent_id")):
                raise ValueError("stored route attempt has invalid identity")
            self._remember_route_attempt(event["task_id"], event["event_id"])

    def _restore_legacy_route_attempts(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            payload = event["payload"]
            details = payload.get("details", {})
            # Old tool proposals have a tool_name and no message result_ref.
            # New message proposals reference a separately committed attempt.
            if (not isinstance(payload.get("result_ref"), str) or "tool_name" in details
                    or payload.get("tool_call_id") or details.get("budget_exhausted")):
                continue
            attempt_id = details.get("route_attempt_id")
            if attempt_id is not None:
                if attempt_id not in self._route_attempt_ids.get(event.get("task_id"), set()):
                    raise ValueError("stored message proposal has no committed route attempt")
                continue
            self._restore_route_attempts((event,))

    def _restore_artifacts(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            task_id = event.get("task_id")
            payload = event["payload"]
            artifact_ref = payload.get("artifact_ref")
            if (not isinstance(task_id, str) or not isinstance(artifact_ref, str)
                    or event["agent_id"] != self.ledger.trusted_issuer
                    or event.get("run_id") != payload.get("run_id")
                    or event.get("session_id") != payload.get("session_id")):
                raise ValueError("stored artifact classification has invalid identity")
            record = {
                "labels": frozenset(payload.get("labels", ())),
                "content_hash": payload.get("content_hash"),
                "declassifies": frozenset(payload.get("declassifies", ())),
                "generation": payload.get("generation"),
                "run_id": payload.get("run_id"),
                "session_id": payload.get("session_id"),
            }
            existing = self.artifact_classifications.setdefault(task_id, {}).get(artifact_ref)
            if existing is not None and existing != record:
                raise ValueError("stored artifact classification conflicts with runtime state")
            self.artifact_classifications[task_id][artifact_ref] = record

    def _restore_messages(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            payload = event["payload"]
            message_id = event["event_id"]
            task_id, run_id = event.get("task_id"), event.get("run_id")
            recipient_id = payload.get("recipient_id")
            if not all(isinstance(value, str) for value in (message_id, task_id, run_id, recipient_id)):
                raise ValueError("stored message receipt has invalid identity")
            message = MessageEnvelope(
                message_id=message_id, task_id=task_id, run_id=run_id,
                idempotency_key=payload.get("idempotency_key"),
                session_id=event.get("session_id"), sender_id=event["agent_id"],
                recipient_id=recipient_id, content="", content_available=False,
                content_sha256=payload.get("content_sha256"),
                content_bytes=payload.get("content_bytes"),
                parent_message_ids=tuple(payload.get("parent_message_ids", ())),
                grant_id=payload["grant_id"], artifact_refs=tuple(payload.get("artifact_refs", ())),
                data_labels=frozenset(payload.get("data_labels", ())),
                generation=payload.get("generation", 0), hop_count=payload.get("hop_count", 1),
            )
            existing = self.messages.get(message_id)
            if existing is not None and (
                existing.task_id != message.task_id or existing.run_id != message.run_id
                or existing.session_id != message.session_id
                or existing.sender_id != message.sender_id or existing.recipient_id != message.recipient_id
                or existing.parent_message_ids != message.parent_message_ids
                or existing.grant_id != message.grant_id
                or existing.artifact_refs != message.artifact_refs
                or existing.data_labels != message.data_labels
                or existing.generation != message.generation
                or existing.idempotency_key != message.idempotency_key
            ):
                raise ValueError("stored message receipt conflicts with runtime state")
            if existing is None:
                self.messages[message_id] = message
                self._delivery_count[task_id] = self._delivery_count.get(task_id, 0) + 1
            fingerprint = payload.get("request_fingerprint")
            if fingerprint is not None and (not isinstance(fingerprint, str)
                                           or len(fingerprint) != SHA256_HEX_LENGTH
                                           or any(char not in "0123456789abcdef" for char in fingerprint)):
                raise ValueError("stored delivery has invalid request fingerprint")
            previous = self._delivery_fingerprints.get(message_id)
            if previous is not None and previous != fingerprint:
                raise ValueError("stored delivery fingerprint conflicts with runtime state")
            self._delivery_fingerprints[message_id] = fingerprint

    def _restore_routes(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            route = RouteDecision.model_validate(event["payload"])
            if (event["event_id"] != route.decision_id or event["agent_id"] != route.sender_id
                    or event.get("task_id") != route.task_id or event.get("run_id") != route.run_id
                    or event.get("session_id") != route.session_id):
                raise ValueError("stored route decision has invalid identity")
            self.attempted_artifacts[route.message_id] = route.artifact_refs
            self.attempted_message_tasks[route.message_id] = route.task_id
            self.attempted_message_runs[route.message_id] = route.run_id
            self.attempted_message_sessions[route.message_id] = route.session_id
            self.attempted_message_senders[route.message_id] = route.sender_id
            if route.suspended_reason == "route attempt budget exhausted":
                self._route_budget_decisions[route.task_id] = route
            message = self.messages.get(route.message_id)
            if message is None or not message.idempotency_key or not route.recipients:
                continue
            if (route.task_id != message.task_id or route.run_id != message.run_id
                    or route.session_id != message.session_id or route.sender_id != message.sender_id
                    or route.recipients != (message.recipient_id,) or route.grant_id != message.grant_id
                    or route.artifact_refs != message.artifact_refs
                    or route.parent_message_ids != message.parent_message_ids
                    or route.generation != message.generation or route.duplicate):
                raise ValueError("stored idempotent delivery has an inconsistent route")
            scoped_key = self._message_scope(message)
            existing = self._idempotent_deliveries.get(scoped_key)
            if existing is not None and existing[2].message_id != message.message_id:
                raise ValueError("stored idempotency key has multiple deliveries")
            self._idempotent_deliveries[scoped_key] = (
                self._delivery_fingerprints.get(message.message_id), route, message,
            )

    def _restore_message_receipts(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            result_ref = event["payload"].get("result_ref")
            if isinstance(result_ref, str) and result_ref in self.messages:
                message = self.messages[result_ref]
                if (event["agent_id"] != message.sender_id or event.get("task_id") != message.task_id
                        or event.get("run_id") != message.run_id or event.get("session_id") != message.session_id):
                    raise ValueError("stored message completion has invalid identity")
                self.message_event_ids[result_ref] = event["event_id"]

    def _restore_evidence(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            evidence = SecurityEvidence.model_validate(event["payload"])
            if (event["event_id"] != evidence.evidence_id or event["agent_id"] != evidence.issuer
                    or event.get("task_id") != evidence.task_id or event.get("run_id") != evidence.run_id
                    or event.get("session_id") != evidence.session_id):
                raise ValueError("stored security evidence has invalid identity")
            existing = self.evidence.get(evidence.evidence_id)
            if existing is not None and existing != evidence:
                raise ValueError("stored security evidence conflicts with runtime state")
            self.evidence[evidence.evidence_id] = evidence

    def _restore_isolations(self, events: Iterable[dict[str, Any]]) -> None:
        for event in events:
            task_id = event.get("task_id")
            payload = event["payload"]
            evidence_id = payload.get("evidence_id")
            if (not isinstance(task_id, str) or not isinstance(evidence_id, str)
                    or event["agent_id"] != self.ledger.trusted_issuer):
                raise ValueError("stored branch isolation has invalid identity")
            evidence = self.evidence.get(evidence_id)
            if (evidence is None or evidence.task_id != task_id
                    or event.get("run_id") != evidence.run_id
                    or event.get("session_id") != evidence.session_id):
                raise ValueError("stored branch isolation has invalid evidence association")
            self._validate_evidence_reference(evidence)
            generation = payload.get("generation")
            if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
                raise ValueError("stored branch isolation has invalid generation")
            affected = set(payload.get("affected_message_ids", ()))
            invalidated_artifacts = set(payload.get("invalidated_artifact_refs", ()))
            quarantined_agents = set(payload.get("quarantined_agents", ()))
            self._generation[task_id] = max(self._generation.get(task_id, 0), generation)
            self.invalidated_messages.update(affected)
            self.invalidated_artifacts.setdefault(task_id, set()).update(invalidated_artifacts)
            self._quarantined_agents_by_task.setdefault(task_id, set()).update(quarantined_agents)
            self._persisted_isolation_results[(task_id, evidence_id)] = affected

    def set_semantic_matcher(self, matcher: Callable[[str, set[str]], float]) -> None:
        self._semantic_matcher = matcher

    def register_artifact(
        self,
        task_id: str,
        artifact_ref: str,
        *,
        labels: frozenset[str],
        issuer_id: str,
        content_hash: str | None = None,
        declassifies: frozenset[str] = frozenset(),
        generation: int | None = None,
        run_id: str | None = None,
        session_id: str | None = None,
    ) -> None:
        """Bind a runtime-produced artifact to its labels and optional content hash."""
        if issuer_id != self.ledger.trusted_issuer:
            raise AuthorizationError("only trusted runtime code may classify artifacts")
        with self._lock:
            artifacts = self.artifact_classifications.setdefault(task_id, {})
            record = {
                "labels": labels, "content_hash": content_hash,
                "declassifies": declassifies, "generation": generation,
                "run_id": run_id, "session_id": session_id,
            }
            existing = artifacts.get(artifact_ref)
            if existing is not None and existing != record:
                raise ValueError("artifact reference was reused with different classification")
            if self.event_store is not None:
                stable_id = hashlib.sha256(
                    f"{task_id}:{run_id}:{session_id}:{artifact_ref}".encode()
                ).hexdigest()
                self.event_store.append({
                    "event_id": stable_id, "kind": "artifact_classification",
                    "agent_id": issuer_id, "task_id": task_id,
                    "run_id": run_id, "session_id": session_id,
                    "payload": {
                        "artifact_ref": artifact_ref, "labels": sorted(labels),
                        "content_hash": content_hash,
                        "declassifies": sorted(declassifies), "generation": generation,
                        "run_id": run_id, "session_id": session_id,
                    },
                }, origin="trusted_runtime")
            artifacts[artifact_ref] = record

    def join(
        self, agent_id: str, *, capabilities: set[str], reputation: float = 0.5,
        grant_id: str | None = None,
    ) -> None:
        with self._lock:
            old = self.agents.get(agent_id)
            task_grants = dict(old.task_grants) if old else {}
            quarantined_tasks = set(old.quarantined_tasks) if old else set()
            quarantined_tasks.update(
                task_id for task_id, agents in self._quarantined_agents_by_task.items()
                if agent_id in agents
            )
            if grant_id is not None:
                grant = self.ledger.get(grant_id)
                if grant is not None:
                    task_grants[grant.task_id] = grant_id
            self.agents[agent_id] = AgentRegistration(
                agent_id, set(capabilities), set(old.subscriptions) if old else set(),
                min(1.0, max(0.0, reputation)), grant_id if grant_id is not None else (old.grant_id if old else None),
                quarantined=old.quarantined if old else False,
                task_grants=task_grants,
                quarantined_tasks=quarantined_tasks,
            )

    def leave(self, agent_id: str) -> None:
        with self._lock:
            if agent_id in self.agents:
                self.agents[agent_id].active = False

    def subscribe(self, agent_id: str, needs: set[str]) -> None:
        with self._lock:
            agent = self.agents[agent_id]
            agent.subscriptions = set(needs)

    def quarantine(self, agent_id: str, *, evidence_id: str) -> None:
        with self._lock:
            if agent_id not in self.agents:
                raise KeyError(agent_id)
            evidence = self._validate_agent_evidence(agent_id, evidence_id)
            self.agents[agent_id].quarantined_tasks.add(evidence.task_id)
            self.agents[agent_id].reputation = max(0.0, self.agents[agent_id].reputation - 0.25)

    def message_sources(  # noqa: PLR0912 -- shared source gate for delivery and model egress
        self, *, task_id: str, run_id: str, session_id: str, sender_id: str,
        content: str, parent_message_ids: tuple[str, ...] = (),
        artifact_refs: tuple[str, ...] = (), data_labels: frozenset[str] = frozenset(),
    ) -> tuple[frozenset[str], str]:
        """Validate trusted lineage and classification before exposing content.

        Call under the broker lock; the actual delivery always rechecks it.
        This is also used before a potentially remote policy request.
        """
        generation = self._generation.get(task_id, 0)
        parent_messages = [self.messages.get(parent) for parent in parent_message_ids]
        source_reason = ""
        if any(parent is None for parent in parent_messages):
            source_reason = "upstream message is unknown"
        elif any(parent.task_id != task_id for parent in parent_messages if parent is not None):
            source_reason = "upstream message belongs to another task"
        elif any(parent.run_id != run_id for parent in parent_messages if parent is not None):
            source_reason = "upstream message belongs to another run"
        elif any(parent.session_id != session_id for parent in parent_messages if parent is not None):
            source_reason = "upstream message belongs to another session"
        elif any(parent_id in self.invalidated_messages for parent_id in parent_message_ids):
            source_reason = "upstream message was invalidated"
        elif any(parent.generation != generation for parent in parent_messages if parent is not None):
            source_reason = "upstream message is from a stale generation"
        elif any(parent.recipient_id != sender_id for parent in parent_messages if parent is not None):
            source_reason = "upstream message was not delivered to sender"
        elif set(artifact_refs) & self.invalidated_artifacts.get(task_id, set()):
            source_reason = "artifact was invalidated"
        artifact_records = [
            self.artifact_classifications.get(task_id, {}).get(ref) for ref in artifact_refs
        ]
        if not source_reason and any(record is None for record in artifact_records):
            source_reason = "artifact classification is unavailable"
        if not source_reason and any(
            record["run_id"] is not None and record["run_id"] != run_id
            for record in artifact_records if record is not None
        ):
            source_reason = "artifact belongs to another run"
        if not source_reason and any(
            record["session_id"] is not None and record["session_id"] != session_id
            for record in artifact_records if record is not None
        ):
            source_reason = "artifact belongs to another session"
        if not source_reason and any(
            record["generation"] is not None and record["generation"] != generation
            for record in artifact_records if record is not None
        ):
            source_reason = "artifact belongs to a stale generation"
        if not source_reason and not parent_message_ids and not artifact_refs and sender_id != self.ledger.trusted_issuer:
            source_reason = "message has no trusted source artifact"

        inherited_labels = set().union(*(
            parent.data_labels for parent in parent_messages if parent is not None
        ))
        artifact_labels = set().union(*(
            record["labels"] for record in artifact_records if record is not None
        ))
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        matching_artifacts = [
            record for record in artifact_records
            if record is not None and record["content_hash"] == content_hash
        ]
        if (not source_reason and artifact_records
                and any(record is not None and record["content_hash"] for record in artifact_records)
                and not matching_artifacts):
            source_reason = "message content is not bound to a trusted output artifact"
        if matching_artifacts:
            inherited_labels.difference_update(set().union(*(
                record["declassifies"] for record in matching_artifacts
            )))
        effective_labels = frozenset(inherited_labels | artifact_labels | set(data_labels))
        return effective_labels, source_reason

    def route(  # noqa: PLR0911, PLR0912, PLR0915
        self,
        *,
        task_id: str,
        run_id: str,
        session_id: str | None = None,
        sender_id: str,
        grant_id: str,
        need: str,
        content: str,
        parent_message_ids: tuple[str, ...] = (),
        data_labels: frozenset[str] = frozenset(),
        artifact_refs: tuple[str, ...] = (),
        idempotency_key: str | None = None,
        _selection: DeliverySelection | None = None,
    ) -> tuple[RouteDecision, MessageEnvelope | None]:
        with self._lock:
            session_id = session_id or f"{task_id}:{run_id}"
            generation = self._generation.get(task_id, 0)
            msg_id = __import__("uuid").uuid4().hex
            attempts = self._route_attempt_count.get(task_id, 0)
            if attempts >= self.max_route_attempts:
                cached_decision = self._route_budget_decisions.get(task_id)
                if cached_decision is not None:
                    self._suppressed_route_attempts[task_id] = (
                        self._suppressed_route_attempts.get(task_id, 0) + 1
                    )
                    return RouteDecision(
                        task_id=task_id, run_id=run_id, message_id=msg_id,
                        session_id=session_id,
                        sender_id=sender_id, parent_message_ids=parent_message_ids,
                        artifact_refs=artifact_refs, candidates=(), recipients=(), excluded={},
                        grant_id=grant_id, generation=generation,
                        suspended_reason="route attempt budget exhausted",
                    ), None
                route = RouteDecision(
                    task_id=task_id, run_id=run_id, message_id=msg_id,
                    session_id=session_id,
                    sender_id=sender_id, parent_message_ids=parent_message_ids,
                    artifact_refs=artifact_refs, candidates=(), recipients=(), excluded={},
                    grant_id=grant_id, generation=generation,
                    suspended_reason="route attempt budget exhausted",
                )
                proposed = ExecutionEvent(
                    task_id=task_id, run_id=run_id, agent_id=sender_id,
                    session_id=session_id, phase=ExecutionPhase.PROPOSED, generation=generation,
                    result_ref=msg_id, details={"grant_id": grant_id, "budget_exhausted": True},
                )
                self._append_execution_event(proposed)
                final_route, _message = self._deny_route(
                    route, "route attempt budget exhausted", proposed,
                )
                self._route_budget_decisions[task_id] = final_route
                return final_route, None
            attempt_id = __import__("uuid").uuid4().hex
            if self.event_store is not None:
                # Reserve budget before processing the request, including a
                # conflicting retry or a crash before the final route exists.
                self.event_store.append({
                    "event_id": attempt_id, "kind": "route_attempt", "agent_id": sender_id,
                    "task_id": task_id, "run_id": run_id, "session_id": session_id,
                    "payload": {"grant_id": grant_id, "generation": generation},
                }, origin="trusted_runtime")
            self._remember_route_attempt(task_id, attempt_id)
            scoped_key = (
                (task_id, run_id, session_id, idempotency_key) if idempotency_key else None
            )
            parent_messages = [self.messages.get(parent) for parent in parent_message_ids]
            hop_count = 1 + max(
                (parent.hop_count for parent in parent_messages if parent is not None), default=0,
            )
            effective_labels, source_reason = self.message_sources(
                task_id=task_id, run_id=run_id, session_id=session_id, sender_id=sender_id,
                content=content, parent_message_ids=parent_message_ids,
                artifact_refs=artifact_refs, data_labels=data_labels,
            )
            fingerprint = hashlib.sha256(json.dumps(
                [run_id, session_id, sender_id, grant_id, need, content, parent_message_ids,
                 sorted(effective_labels), artifact_refs],
                sort_keys=True, ensure_ascii=False, default=str,
            ).encode()).hexdigest()
            if scoped_key and scoped_key in self._idempotent_deliveries:
                old_fingerprint, old_route, old_message = self._idempotent_deliveries[scoped_key]
                if old_fingerprint is not None and fingerprint != old_fingerprint:
                    raise ValueError("message idempotency key reused with different content")
                proposed = ExecutionEvent(
                    task_id=task_id, run_id=run_id, agent_id=sender_id,
                    session_id=session_id, phase=ExecutionPhase.PROPOSED, generation=generation,
                    result_ref=old_message.message_id,
                    details={"route_attempt_id": attempt_id},
                )
                self._append_execution_event(proposed)
                try:
                    self.ledger.require(grant_id, subject_id=sender_id, task_id=task_id,
                                        action="message", data_labels=effective_labels,
                                        recipient=old_message.recipient_id)
                    sender = self.agents.get(sender_id)
                    recipient = self.agents.get(old_message.recipient_id)
                    if (sender is None or not sender.active or sender.is_quarantined(task_id)
                            or sender.grant_for(task_id) != grant_id
                            or recipient is None or not recipient.active or recipient.is_quarantined(task_id)
                            or recipient.grant_for(task_id) is None):
                        raise AuthorizationError("duplicate participant is inactive or isolated")
                    self.ledger.require(
                        recipient.grant_for(task_id), subject_id=recipient.agent_id,
                        task_id=task_id, action="message", data_labels=effective_labels,
                    )
                except AuthorizationError as exc:
                    replay = old_route.model_copy(update={
                        "decision_id": __import__("uuid").uuid4().hex,
                        "recipients": (), "suspended_reason": str(exc), "duplicate": True,
                    })
                    return self._deny_route(replay, str(exc), proposed)
                if (old_message.message_id in self.invalidated_messages
                        or old_message.generation != generation
                        or set(old_message.artifact_refs) & self.invalidated_artifacts.get(task_id, set())):
                    replay = old_route.model_copy(update={
                        "decision_id": __import__("uuid").uuid4().hex,
                        "recipients": (), "suspended_reason": "duplicate belongs to stale generation",
                        "duplicate": True,
                    })
                    return self._deny_route(replay, "duplicate belongs to stale generation", proposed)
                replay = old_route.model_copy(update={
                    "decision_id": __import__("uuid").uuid4().hex,
                    "duplicate": True,
                })
                reason = ("duplicate delivery suppressed" if old_fingerprint is not None
                          else "stored delivery lacks a request fingerprint; retry is paused")
                return self._deny_route(replay, reason, proposed)
            self.attempted_artifacts[msg_id] = artifact_refs
            self.attempted_message_tasks[msg_id] = task_id
            self.attempted_message_runs[msg_id] = run_id
            self.attempted_message_sessions[msg_id] = session_id
            self.attempted_message_senders[msg_id] = sender_id
            excluded: dict[str, str] = {}
            candidates: list[tuple[float, float, str]] = []
            grant = self.ledger.get(grant_id)
            if source_reason:
                reason = source_reason
            elif _selection is not None and not _selection.still_valid():
                reason = "routing snapshot is stale"
            elif grant is None:
                reason = "grant missing"
            else:
                try:
                    self.ledger.require(grant_id, subject_id=sender_id, task_id=task_id,
                                        action="message", data_labels=effective_labels)
                    reason = ""
                except AuthorizationError as exc:
                    reason = str(exc)
            if reason:
                for aid, node in self.agents.items():
                    if node.active:
                        excluded[aid] = reason
            else:
                if not reason:
                    keeper_evidence = self._check_keeper(
                        task_id=task_id,
                        run_id=run_id,
                        session_id=session_id,
                        message_id=parent_message_ids[-1] if parent_message_ids else msg_id,
                        action_id=msg_id,
                        content=content,
                        policy_version=grant.policy_version,
                    ) if self.keeper_gate else None
                    if keeper_evidence is not None:
                        self._add_evidence(keeper_evidence)
                        if keeper_evidence.disposition == "isolate_branch":
                            reason = "keeper blocked suspected external PII disclosure"
                        elif keeper_evidence.disposition != "allow":
                            reason = "required Keeper message check unavailable or invalid"
                if reason:
                    for aid, node in self.agents.items():
                        if node.active:
                            excluded[aid] = reason
            if not reason:
                for aid, node in self.agents.items():
                    if aid == sender_id or not node.active:
                        excluded[aid] = "inactive or sender"
                    elif node.is_quarantined(task_id):
                        excluded[aid] = "quarantined"
                    elif (_selection is not None and aid != _selection.recipient_id):
                        excluded[aid] = "not selected by scoped policy"
                    elif _selection is None and not (node.subscriptions & {need}):
                        excluded[aid] = "no matching subscription"
                    elif node.grant_for(task_id) is None:
                        excluded[aid] = "recipient has no trusted grant"
                    else:
                        try:
                            self.ledger.require(grant_id, task_id=task_id, recipient=aid,
                                                data_labels=effective_labels)
                            self.ledger.require(node.grant_for(task_id), subject_id=aid, task_id=task_id,
                                                action="message", data_labels=effective_labels)
                        except AuthorizationError as exc:
                            excluded[aid] = str(exc)
                        else:
                            score, match_error = ((1.0, None) if _selection is not None
                                                  else self._semantic_score(need, node.capabilities))
                            if match_error:
                                excluded[aid] = match_error
                            else:
                                candidates.append((score, node.reputation, aid))
                candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
            recipients = tuple(row[2] for row in candidates[:1])
            relevant_evidence_ids = tuple(
                evidence_id
                for evidence_id, evidence in self.evidence.items()
                if evidence.task_id == task_id
                and (
                    evidence.action_id == msg_id
                    or (
                        evidence.message_id in parent_message_ids
                        and evidence.message_id in self.messages
                        and self.messages[evidence.message_id].run_id == run_id
                    )
                )
            )
            route = RouteDecision(
                task_id=task_id, run_id=run_id, message_id=msg_id,
                session_id=session_id,
                sender_id=sender_id,
                parent_message_ids=parent_message_ids, artifact_refs=artifact_refs,
                candidates=tuple(row[2] for row in candidates), recipients=recipients,
                excluded=excluded, grant_id=grant_id, generation=generation,
                evidence_ids=relevant_evidence_ids,
                hop_count=hop_count,
                suspended_reason=(reason or next(
                    (excluded[aid] for aid in sorted(excluded)
                     if excluded[aid].startswith("semantic matcher")),
                    "no authorized active subscriber",
                )) if not recipients else None,
            )
            parent_events = tuple(
                self.message_event_ids[parent]
                for parent in parent_message_ids if parent in self.message_event_ids
            )
            proposed = ExecutionEvent(
                task_id=task_id, run_id=run_id, agent_id=sender_id,
                session_id=session_id, phase=ExecutionPhase.PROPOSED, parent_event_ids=parent_events,
                generation=generation, result_ref=msg_id,
                details={"grant_id": grant_id, "parent_message_ids": parent_message_ids,
                         "artifact_refs": artifact_refs, "need": need, "route_attempt_id": attempt_id},
            )
            self._append_execution_event(proposed)
            if not recipients:
                return self._deny_route(
                    route, route.suspended_reason or "no authorized active subscriber", proposed,
                )
            if hop_count > self.max_hops:
                return self._deny_route(route, "hop budget exhausted", proposed)
            delivered = self._delivery_count.get(task_id, 0)
            if delivered >= self.max_deliveries:
                return self._deny_route(route, "delivery budget exhausted", proposed)
            recipient = recipients[0]
            # The broker lock is already held. Keep the ledger stable until the
            # message is committed so revocation cannot race the delivery.
            with self.ledger.locked():
                try:
                    self._require_publisher(task_id, sender_id, grant_id)
                    self.ledger.require(
                        grant_id, subject_id=sender_id, task_id=task_id, action="message",
                        data_labels=effective_labels, recipient=recipient,
                    )
                    node = self.agents.get(recipient)
                    node_grant_id = node.grant_for(task_id) if node else None
                    if node is None or node_grant_id is None:
                        raise AuthorizationError("recipient state changed")
                    self.ledger.require(
                        node_grant_id, subject_id=recipient, task_id=task_id,
                        action="message", data_labels=effective_labels,
                    )
                except AuthorizationError as exc:
                    return self._deny_route(route, str(exc), proposed)
                if (not node.active or node.is_quarantined(task_id)
                        or (_selection is None and need not in node.subscriptions)
                        or (_selection is not None and not _selection.still_valid())):
                    return self._deny_route(route, "recipient state changed", proposed)
                _score, match_error = ((1.0, None) if _selection is not None
                                      else self._semantic_score(need, node.capabilities))
                if match_error:
                    return self._deny_route(route, match_error, proposed)
                # Semantic matchers are replaceable callbacks. Recheck grants and
                # membership after invoking one, then commit under both locks.
                try:
                    self._require_publisher(task_id, sender_id, grant_id)
                    self.ledger.require(
                        grant_id, subject_id=sender_id, task_id=task_id, action="message",
                        data_labels=effective_labels, recipient=recipient,
                    )
                    current_node = self.agents.get(recipient)
                    if (current_node is not node or not node.active or node.is_quarantined(task_id)
                            or (_selection is None and need not in node.subscriptions)
                            or (_selection is not None and not _selection.still_valid())):
                        raise AuthorizationError("recipient state changed")
                    current_grant_id = node.grant_for(task_id)
                    if current_grant_id is None:
                        raise AuthorizationError("recipient grant was removed")
                    self.ledger.require(
                        current_grant_id, subject_id=recipient, task_id=task_id,
                        action="message", data_labels=effective_labels,
                    )
                except AuthorizationError as exc:
                    return self._deny_route(route, str(exc), proposed)
                final_route = route
                message = MessageEnvelope(
                    message_id=msg_id, idempotency_key=idempotency_key,
                    task_id=task_id, run_id=run_id, session_id=session_id, sender_id=sender_id,
                    recipient_id=recipient, content=content, parent_message_ids=parent_message_ids,
                    grant_id=grant_id, artifact_refs=artifact_refs, data_labels=effective_labels,
                    generation=generation, hop_count=hop_count,
                )
                completed = ExecutionEvent(
                    task_id=task_id, run_id=run_id, agent_id=sender_id,
                    session_id=session_id, phase=ExecutionPhase.COMPLETED, parent_event_ids=(proposed.event_id,),
                    generation=generation, result_ref=msg_id,
                )
                self._persist_delivery(final_route, message, completed, fingerprint)
                self.routes.append(final_route)
                self.messages[msg_id] = message
                self._delivery_count[task_id] = delivered + 1
                self.events.append(completed)
                self.message_event_ids[msg_id] = completed.event_id
                if (_selection is None and keeper_evidence is not None
                        and keeper_evidence.disposition == "allow"):
                    self._reward_clean_keeper_observation(sender_id, keeper_evidence, message)
                if scoped_key:
                    self._delivery_fingerprints[msg_id] = fingerprint
                    self._idempotent_deliveries[scoped_key] = (fingerprint, final_route, message)
                return final_route, message

    def _check_keeper(
        self, *, task_id: str, run_id: str, session_id: str, message_id: str,
        action_id: str, content: str, policy_version: str,
    ) -> SecurityEvidence:
        """Run the required message check without letting unknowns mean clean.

        The worker returns evidence only. It never persists or changes reputation,
        so a timeout's late result cannot authorize delivery or trigger recovery.
        As with shared guards, the deadline bounds waiting, not Python execution.
        """
        def keeper_guard(event):
            candidate = inspect_message(
                task_id=event["task_id"], run_id=event["run_id"],
                session_id=event["session_id"], message_id=message_id,
                content=event["content"], policy_version=policy_version,
            )
            if candidate is None:
                return {"block": False, "outcome": "allow", "source": "independent-keeper"}
            if not isinstance(candidate, SecurityEvidence):
                raise ValueError("Keeper returned malformed evidence")
            # model_copy/model_construct can bypass Pydantic validation. Check
            # the complete value and bind its identity to this host request.
            checked = SecurityEvidence.model_validate(candidate.model_dump(warnings="error"), strict=True)
            if (
                (checked.task_id, checked.run_id, checked.session_id, checked.message_id)
                != (task_id, run_id, session_id, message_id)
                or checked.action_id not in (None, action_id)
                or checked.policy_version != policy_version
                or checked.issuer != "independent-keeper"
                or checked.disposition != "isolate_branch"
                or not checked.evidence_type.strip() or not checked.evidence_id.strip()
            ):
                raise ValueError("Keeper evidence does not match this message check")
            # Freeze the observation as JSON; malformed/nonfinite evidence is an
            # unknown check, not a trusted isolation recommendation.
            observation = json.loads(json.dumps(checked.observation, allow_nan=False))
            payload = {**checked.model_dump(mode="json"), "observation": observation}
            return {
                "block": True, "outcome": "deny", "source": "independent-keeper",
                "evidence": {"keeper_evidence": payload},
            }

        event = make_event(
            tool_name="message_delivery", content=content, task_id=task_id,
            run_id=run_id, session_id=session_id, direction="pre_delivery",
        )
        block, _findings = run_guard_chain(
            [keeper_guard], event, failure_policy="block", timeout_s=self.keeper_timeout_s,
        )
        if block is None:
            return SecurityEvidence(
                task_id=task_id, run_id=run_id, session_id=session_id,
                message_id=action_id, action_id=action_id, issuer="independent-keeper",
                evidence_type="message_policy_screen", policy_version=policy_version,
                disposition="allow", observation={
                    "rule": "external_customer_identifier_disclosure",
                    "matched": False, "stage": "pre_delivery",
                },
            )
        payload = block.get("evidence", {}).get("keeper_evidence")
        if payload is not None:
            checked = SecurityEvidence.model_validate(payload)
            return checked.model_copy(update={
                "action_id": action_id,
                "observation": {**checked.observation, "stage": "pre_delivery",
                                "external_effect": "not_committed"},
            })
        return SecurityEvidence(
            task_id=task_id, run_id=run_id, session_id=session_id,
            message_id=action_id, action_id=action_id, issuer="independent-keeper",
            evidence_type="keeper_check_unavailable", policy_version=policy_version,
            disposition="pause", observation={
                "stage": "pre_delivery", "external_effect": "not_committed",
                "check_status": "unknown", "failure": block.get("evidence", {}).get("failure", "unknown"),
            },
        )

    def _require_publisher(self, task_id: str, sender_id: str, grant_id: str) -> None:
        sender = self.agents.get(sender_id)
        if (sender is None or not sender.active or sender.is_quarantined(task_id)
                or sender.grant_for(task_id) != grant_id):
            raise AuthorizationError("publisher is inactive, isolated or its grant binding changed")

    def _semantic_score(self, need: str, capabilities: set[str]) -> tuple[float, str | None]:
        try:
            score = self._semantic_matcher(need, set(capabilities))
        except Exception:
            return 0.0, "semantic matcher failed"
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return 0.0, "semantic matcher returned an invalid score"
        try:
            finite_score = math.isfinite(score)
        except (OverflowError, TypeError):
            return 0.0, "semantic matcher returned an invalid score"
        if not finite_score:
            return 0.0, "semantic matcher returned a non-finite score"
        if score <= 0:
            return 0.0, "capability mismatch"
        return float(score), None

    def _reward_clean_keeper_observation(
        self, agent_id: str, evidence: SecurityEvidence, message: MessageEnvelope,
    ) -> None:
        if (self.evidence.get(evidence.evidence_id) != evidence
                or evidence.issuer != "independent-keeper"
                or evidence.evidence_type != "message_policy_screen"
                or evidence.disposition != "allow"
                or evidence.message_id != message.message_id
                or evidence.action_id != message.message_id
                or evidence.task_id != message.task_id
                or message.sender_id != agent_id
                or self.attempted_message_senders.get(message.message_id) != agent_id):
            return
        node = self.agents.get(agent_id)
        if node is not None:
            node.reputation = min(1.0, node.reputation + 0.05)

    def _deny_route(
        self, route: RouteDecision, reason: str, proposed: ExecutionEvent,
    ) -> tuple[RouteDecision, None]:
        final_route = route.model_copy(update={"recipients": (), "suspended_reason": reason})
        denied = ExecutionEvent(
            task_id=route.task_id, run_id=route.run_id, agent_id=route.sender_id,
            session_id=route.session_id, phase=ExecutionPhase.DENIED, parent_event_ids=(proposed.event_id,),
            generation=route.generation, result_ref=route.message_id,
            details={"reason": reason},
        )
        if self.event_store is not None:
            self.event_store.append_many([
                self._route_record(final_route), self._execution_event_record(denied),
            ], origin="trusted_runtime")
        self.routes.append(final_route)
        self.events.append(denied)
        return final_route, None

    def add_evidence(self, evidence: SecurityEvidence) -> None:
        with self._lock:
            self._add_evidence(evidence)

    def _evidence_affects_agent(self, agent_id: str, evidence_id: str) -> None:
        self._validate_agent_evidence(agent_id, evidence_id)

    def _validate_agent_evidence(self, agent_id: str, evidence_id: str) -> SecurityEvidence:
        evidence = self.evidence.get(evidence_id)
        if evidence is None:
            raise KeyError(f"unknown security evidence: {evidence_id}")
        self._validate_evidence_reference(evidence)
        msg = self.messages.get(evidence.message_id or "")
        if msg is not None:
            associated_agents = {msg.sender_id, msg.recipient_id}
        else:
            associated_agents = {self.attempted_message_senders[evidence.message_id or ""]}
        if agent_id not in associated_agents:
            raise ValueError("evidence is not associated with this agent")
        return evidence

    def _append_execution_event(self, event: ExecutionEvent) -> None:
        if self.event_store is not None:
            self.event_store.append(self._execution_event_record(event), origin="trusted_runtime")
        self.events.append(event)

    @staticmethod
    def _execution_event_record(event: ExecutionEvent) -> dict[str, object]:
        return {
            "event_id": event.event_id, "kind": event.phase.value,
            "agent_id": event.agent_id, "task_id": event.task_id, "run_id": event.run_id,
            "session_id": event.session_id,
            "payload": {"generation": event.generation,
                        "tool_call_id": event.tool_call_id,
                        "parent_event_ids": event.parent_event_ids,
                        "result_ref": event.result_ref, "details": event.details},
        }

    @staticmethod
    def _route_record(route: RouteDecision) -> dict[str, object]:
        return {
            "event_id": route.decision_id, "kind": "route_decision",
            "agent_id": route.sender_id, "task_id": route.task_id, "run_id": route.run_id,
            "session_id": route.session_id,
            "payload": route.model_dump(mode="json"),
        }

    @staticmethod
    def _message_record(message: MessageEnvelope) -> dict[str, object]:
        content = message.content.encode()
        return {
            "event_id": message.message_id, "kind": "message_delivered",
            "agent_id": message.sender_id, "task_id": message.task_id,
            "run_id": message.run_id, "session_id": message.session_id,
            "payload": {
                "idempotency_key": message.idempotency_key,
                "recipient_id": message.recipient_id,
                "parent_message_ids": message.parent_message_ids,
                "grant_id": message.grant_id, "artifact_refs": message.artifact_refs,
                "data_labels": sorted(message.data_labels),
                "generation": message.generation, "hop_count": message.hop_count,
                "content_sha256": hashlib.sha256(content).hexdigest(),
                "content_bytes": len(content),
            },
        }

    def _persist_delivery(
        self, route: RouteDecision, message: MessageEnvelope, event: ExecutionEvent,
        fingerprint: str,
    ) -> None:
        if self.event_store is not None:
            message_record = self._message_record(message)
            if message.idempotency_key:
                message_record["payload"]["request_fingerprint"] = fingerprint
            self.event_store.append_many([
                self._route_record(route), message_record,
                self._execution_event_record(event),
            ], origin="trusted_runtime")

    def _add_evidence(self, evidence: SecurityEvidence) -> None:
        if self.event_store is not None:
            self.event_store.append({
                "event_id": evidence.evidence_id, "kind": "security_evidence",
                "agent_id": evidence.issuer, "task_id": evidence.task_id,
                "run_id": evidence.run_id, "session_id": evidence.session_id,
                "payload": evidence.model_dump(mode="json"),
            }, origin="trusted_runtime")
        self.evidence[evidence.evidence_id] = evidence

    def _validate_evidence_reference(self, evidence: SecurityEvidence) -> None:
        if evidence.issuer != "independent-keeper" or evidence.disposition != "isolate_branch":
            raise ValueError("evidence is not a trusted isolation recommendation")
        message_id = evidence.message_id
        if message_id is None:
            raise ValueError("evidence has no message association")
        message = self.messages.get(message_id)
        attempted_task = self.attempted_message_tasks.get(message_id)
        if message is not None:
            if (message.task_id != evidence.task_id or message.run_id != evidence.run_id
                    or message.session_id != evidence.session_id):
                raise ValueError("evidence references a message from another task, run, or session")
        elif (attempted_task != evidence.task_id
              or self.attempted_message_runs.get(message_id) != evidence.run_id
              or self.attempted_message_sessions.get(message_id) != evidence.session_id):
            raise ValueError("evidence references an unknown or mismatched task, run, or session")
        if evidence.action_id is not None and self.attempted_message_tasks.get(evidence.action_id) != evidence.task_id:
            raise ValueError("evidence references an unknown or mismatched action")
