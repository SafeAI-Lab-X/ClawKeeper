"""Trusted tool entry point with authorization, execution receipts, and output gates."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from clawkeeper_core.adapters.base import (
    DEFAULT_PRE_TOOL_GUARDS,
    GuardCallable,
    make_event,
    run_guard_chain,
    run_pre_tool_guards,
)
from clawkeeper_core.coordination.authorization import AuthorizationError
from clawkeeper_core.coordination.broker import LocalBroker
from clawkeeper_core.coordination.schemas import ExecutionEvent, ExecutionPhase, SecurityEvidence
from clawkeeper_core.guards.credential_redact import credential_redact_guard
from clawkeeper_core.guards.return_content_scan import return_content_scan_guard


@dataclass
class ToolBinding:
    handler: Callable[..., Any]
    classify: Callable[[Any], frozenset[str]]
    declassifies: frozenset[str]
    pre_guards: list[GuardCallable]
    result_guards: list[GuardCallable]
    required_action: str


class ToolExecutionBlocked(PermissionError):
    pass


def snapshot_tool_result(value: Any) -> tuple[Any, str]:
    """Detach a tool value so scanning and delivery use the same JSON/text.

    Opaque Python objects and non-finite numbers have no supported wire value.
    A serializer must run before this boundary, never after the required scan.
    """
    if isinstance(value, str):
        text = str(value)
        return text, text
    text = json.dumps(value, ensure_ascii=False, allow_nan=False)
    return json.loads(text), text


class TrustedToolRunner:
    """Trusted-host tool execution with bounded mandatory guard checks.

    Timeouts withhold execution/output; they do not terminate Python workers
    or undo a handler's already committed side effects. Custom guards are
    trusted code and must not perform external side effects themselves.
    """

    def __init__(self, broker: LocalBroker, *, guard_timeout_s: float = 2.0):
        if not math.isfinite(guard_timeout_s) or guard_timeout_s <= 0:
            raise ValueError("guard_timeout_s must be finite and positive")
        self.broker = broker
        self.guard_timeout_s = guard_timeout_s
        self.tools: dict[str, ToolBinding] = {}
        self.events: list[ExecutionEvent] = []
        self.evidence: list[SecurityEvidence] = []
        self.artifacts: dict[str, Any] = {}

    def register(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        classify: Callable[[Any], frozenset[str]] = lambda _result: frozenset(),
        declassifies: frozenset[str] = frozenset(),
        pre_guards: list[GuardCallable] | None = None,
        result_guards: list[GuardCallable] | None = None,
        required_action: str = "tool",
    ) -> None:
        if name in self.tools:
            raise ValueError(f"tool already registered: {name}")
        self.tools[name] = ToolBinding(
            handler=handler, classify=classify,
            declassifies=declassifies,
            pre_guards=[*DEFAULT_PRE_TOOL_GUARDS, *(pre_guards or [])],
            result_guards=list(result_guards) if result_guards is not None else [
                return_content_scan_guard, credential_redact_guard,
            ],
            required_action=required_action,
        )

    def execute(  # noqa: PLR0912, PLR0915
        self,
        *,
        task_id: str,
        run_id: str,
        agent_id: str,
        grant_id: str,
        tool_name: str,
        args: dict[str, Any],
        parent_event_ids: tuple[str, ...] = (),
        source_artifact_refs: tuple[str, ...] = (),
        tool_call_id: str | None = None,
        session_id: str | None = None,
    ) -> tuple[Any, frozenset[str], str]:
        tool_call_id = tool_call_id or uuid4().hex
        session_id = session_id or f"{task_id}:{run_id}"
        proposal = self._event(
            task_id, run_id, agent_id, ExecutionPhase.PROPOSED,
            parent_event_ids, self.broker._generation.get(task_id, 0),
            details={"source_artifact_refs": source_artifact_refs,
                     "grant_id": grant_id, "tool_name": tool_name},
            tool_call_id=tool_call_id, session_id=session_id,
        )
        self._append_execution_event(proposal)
        node = self.broker.agents.get(agent_id)
        generation = self.broker._generation.get(task_id, 0)
        source_labels: set[str] = set()
        try:
            if (node is None or not node.active or node.is_quarantined(task_id)
                    or node.grant_for(task_id) != grant_id):
                raise AuthorizationError("agent is not active")
            for artifact_ref in source_artifact_refs:
                if artifact_ref in self.broker.invalidated_artifacts.get(task_id, set()):
                    raise AuthorizationError("source artifact was invalidated")
                artifact = self.broker.artifact_classifications.get(task_id, {}).get(artifact_ref)
                if artifact is None:
                    raise AuthorizationError("source artifact classification is unavailable")
                if artifact["run_id"] is not None and artifact["run_id"] != run_id:
                    raise AuthorizationError("source artifact belongs to another run")
                if artifact["session_id"] is not None and artifact["session_id"] != session_id:
                    raise AuthorizationError("source artifact belongs to another session")
                if artifact["generation"] is not None and artifact["generation"] != generation:
                    raise AuthorizationError("source artifact belongs to a stale generation")
                source_labels.update(artifact["labels"])
            self.broker.ledger.require(
                grant_id, subject_id=agent_id, task_id=task_id, action="tool", tool=tool_name,
                data_labels=frozenset(source_labels),
            )
            binding = self.tools[tool_name]
            if binding.required_action != "tool":
                self.broker.ledger.require(
                    grant_id, subject_id=agent_id, task_id=task_id,
                    action=binding.required_action, tool=tool_name,
                    data_labels=frozenset(source_labels),
                )
        except (AuthorizationError, KeyError) as exc:
            self._deny(proposal, task_id, run_id, agent_id, str(exc))
            raise ToolExecutionBlocked(str(exc)) from exc

        try:
            if not isinstance(args, dict):
                raise TypeError("tool arguments must be a JSON object")
            args, _ = snapshot_tool_result(args)
        except Exception as exc:
            self._deny(proposal, task_id, run_id, agent_id, "tool arguments have no supported JSON representation")
            raise ToolExecutionBlocked("tool arguments have no supported JSON representation") from exc

        guard_event = make_event(
            tool_name=tool_name, params=args, task_id=task_id, run_id=run_id,
            agent_id=agent_id, session_id=session_id, tool_call_id=tool_call_id,
            direction="pre_tool_call",
        )
        blocking, decisions = run_pre_tool_guards(
            guard_event, binding.pre_guards, timeout_s=self.guard_timeout_s,
        )
        self._record_guard_evidence(task_id, run_id, session_id, proposal.event_id, decisions)
        if blocking is not None:
            self._deny(proposal, task_id, run_id, agent_id, blocking.get("reason", "tool blocked"))
            raise ToolExecutionBlocked(blocking.get("reason", "tool blocked"))

        # Keep task state and authorization stable from the final check through
        # handler completion. This closes revocation/isolation races at the
        # actual side-effect boundary.
        with self.broker._lock, self.broker.ledger.locked():
            try:
                current_node = self.broker.agents.get(agent_id)
                if (current_node is not node or not node.active or node.is_quarantined(task_id)
                        or node.grant_for(task_id) != grant_id
                        or self.broker._generation.get(task_id, 0) != generation):
                    raise AuthorizationError("agent or task state changed before execution")
                self.broker.ledger.require(
                    grant_id, subject_id=agent_id, task_id=task_id, action="tool", tool=tool_name,
                    data_labels=frozenset(source_labels),
                )
                if binding.required_action != "tool":
                    self.broker.ledger.require(
                        grant_id, subject_id=agent_id, task_id=task_id,
                        action=binding.required_action, tool=tool_name,
                        data_labels=frozenset(source_labels),
                    )
            except AuthorizationError as exc:
                self._deny(proposal, task_id, run_id, agent_id, str(exc))
                raise ToolExecutionBlocked(str(exc)) from exc

            started = self._event(
                task_id, run_id, agent_id, ExecutionPhase.STARTED,
                (proposal.event_id,), generation,
                details={"grant_id": grant_id, "tool_name": tool_name},
                tool_call_id=tool_call_id, session_id=session_id,
            )
            self._append_execution_event(started)
            try:
                result = binding.handler(**args)
            except Exception:
                self._append_execution_event(self._event(
                    task_id, run_id, agent_id, ExecutionPhase.FAILED,
                    (started.event_id,), generation,
                    details={"grant_id": grant_id, "tool_name": tool_name, "failure": "handler"},
                    tool_call_id=tool_call_id, session_id=session_id,
                ))
                raise

        if (generation != self.broker._generation.get(task_id, 0)
                or not node.active or node.is_quarantined(task_id)):
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.FAILED,
                (started.event_id,), generation,
                details={"grant_id": grant_id, "tool_name": tool_name, "failure": "stale_result"},
                tool_call_id=tool_call_id, session_id=session_id,
            ))
            raise ToolExecutionBlocked("tool result belongs to a stale or isolated execution")
        try:
            self.broker.ledger.require(
                grant_id, subject_id=agent_id, task_id=task_id, action="tool", tool=tool_name,
                data_labels=frozenset(source_labels),
            )
            if binding.required_action != "tool":
                self.broker.ledger.require(
                    grant_id, subject_id=agent_id, task_id=task_id,
                    action=binding.required_action, tool=tool_name,
                    data_labels=frozenset(source_labels),
                )
        except AuthorizationError as exc:
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.FAILED,
                (started.event_id,), generation,
                details={"grant_id": grant_id, "tool_name": tool_name, "failure": "revoked"},
                tool_call_id=tool_call_id, session_id=session_id,
            ))
            raise ToolExecutionBlocked("grant was revoked while tool was running") from exc

        try:
            result, result_text = snapshot_tool_result(result)
        except Exception as exc:
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.FAILED,
                (started.event_id,), generation,
                details={"grant_id": grant_id, "tool_name": tool_name, "failure": "result_serialization"},
                tool_call_id=tool_call_id, session_id=session_id,
            ))
            raise ToolExecutionBlocked("tool result has no supported JSON/text representation") from exc
        content_event = make_event(
            tool_name=tool_name, content=result_text, params={"result": result_text},
            task_id=task_id, run_id=run_id, agent_id=agent_id, session_id=session_id,
            tool_call_id=tool_call_id, direction="return_content",
        )
        output_block, output_decisions = run_guard_chain(
            binding.result_guards, content_event, failure_policy="block",
            timeout_s=self.guard_timeout_s,
        )
        self._record_guard_evidence(task_id, run_id, session_id, started.event_id, output_decisions)
        if output_block:
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.FAILED,
                (started.event_id,), generation,
                details={"grant_id": grant_id, "tool_name": tool_name, "failure": "result_guard"},
                tool_call_id=tool_call_id, session_id=session_id,
            ))
            raise ToolExecutionBlocked(output_block.get("reason", "tool result blocked"))
        if isinstance(result, str):
            result = content_event.get("content", result)
        elif content_event.get("content") != result_text:
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.FAILED,
                (started.event_id,), generation,
                details={"grant_id": grant_id, "tool_name": tool_name, "failure": "unsupported_replacement"},
                tool_call_id=tool_call_id, session_id=session_id,
            ))
            raise ToolExecutionBlocked("structured output required unsupported replacement")

        # Isolation may race a slow result guard. Fence again while holding the
        # same task lock through artifact publication and the caller handoff.
        with self.broker._lock, self.broker.ledger.locked():
            current_node = self.broker.agents.get(agent_id)
            if (current_node is not node or not node.active or node.is_quarantined(task_id)
                    or self.broker._generation.get(task_id, 0) != generation):
                self._append_execution_event(self._event(
                    task_id, run_id, agent_id, ExecutionPhase.FAILED,
                    (started.event_id,), generation,
                    details={"grant_id": grant_id, "tool_name": tool_name, "failure": "stale_result"},
                    tool_call_id=tool_call_id, session_id=session_id,
                ))
                raise ToolExecutionBlocked("tool result belongs to a stale or isolated execution")
            try:
                self.broker.ledger.require(
                    grant_id, subject_id=agent_id, task_id=task_id,
                    action="tool", tool=tool_name, data_labels=frozenset(source_labels),
                )
                if binding.required_action != "tool":
                    self.broker.ledger.require(
                        grant_id, subject_id=agent_id, task_id=task_id,
                        action=binding.required_action, tool=tool_name,
                        data_labels=frozenset(source_labels),
                    )
            except AuthorizationError as exc:
                self._append_execution_event(self._event(
                    task_id, run_id, agent_id, ExecutionPhase.FAILED,
                    (started.event_id,), generation,
                    details={"grant_id": grant_id, "tool_name": tool_name, "failure": "revoked"},
                    tool_call_id=tool_call_id, session_id=session_id,
                ))
                raise ToolExecutionBlocked("grant was revoked while tool was running") from exc
            try:
                labels = frozenset(
                    set(binding.classify(snapshot_tool_result(result)[0]))
                    | (source_labels - set(binding.declassifies))
                )
            except Exception as exc:
                self._append_execution_event(self._event(
                    task_id, run_id, agent_id, ExecutionPhase.FAILED,
                    (started.event_id,), generation,
                    details={"grant_id": grant_id, "tool_name": tool_name, "failure": "result_classification"},
                    tool_call_id=tool_call_id, session_id=session_id,
                ))
                raise ToolExecutionBlocked("tool result classification failed") from exc
            delivered_text = result if isinstance(result, str) else result_text
            artifact_ref = f"artifact:{uuid4().hex}"
            self.broker.register_artifact(
                task_id, artifact_ref, labels=labels,
                issuer_id=self.broker.ledger.trusted_issuer,
                content_hash=hashlib.sha256(delivered_text.encode()).hexdigest(),
                declassifies=binding.declassifies,
                generation=generation,
                run_id=run_id,
                session_id=session_id,
            )
            self.artifacts[artifact_ref] = snapshot_tool_result(result)[0]
            completion_details = {"grant_id": grant_id, "tool_name": tool_name}
            if isinstance(result, dict) and isinstance(result.get("outbox_id"), str):
                completion_details["side_effect_receipt_id"] = result["outbox_id"]
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.COMPLETED,
                (started.event_id,), generation, result_ref=artifact_ref,
                details=completion_details,
                tool_call_id=tool_call_id, session_id=session_id,
            ))
            return result, labels, artifact_ref

    def _event(
        self, task_id, run_id, agent_id, phase, parents=(), generation=0, result_ref=None,
        details=None, tool_call_id=None, session_id=None,
    ) -> ExecutionEvent:
        return ExecutionEvent(
            task_id=task_id, run_id=run_id, agent_id=agent_id,
            phase=phase, session_id=session_id, parent_event_ids=tuple(parents), generation=generation,
            tool_call_id=tool_call_id, result_ref=result_ref, details=details or {},
        )

    def _append_execution_event(self, event: ExecutionEvent) -> None:
        if self.broker.event_store is not None:
            self.broker.event_store.append(
                self.broker._execution_event_record(event), origin="trusted_runtime",
            )
        self.events.append(event)

    def _deny(self, proposed, task_id, run_id, agent_id, reason):
        self._append_execution_event(self._event(
            task_id, run_id, agent_id, ExecutionPhase.DENIED,
            (proposed.event_id,), proposed.generation,
            details={**proposed.details, "reason": reason},
            tool_call_id=proposed.tool_call_id, session_id=proposed.session_id,
        ))

    def _record_guard_evidence(self, task_id, run_id, session_id, action_id, decisions):
        for decision in decisions:
            evidence = SecurityEvidence(
                task_id=task_id, run_id=run_id, session_id=session_id,
                action_id=action_id, issuer=decision.get("source", "guard"),
                evidence_type="guard_decision",
                observation={"block": decision.get("block"), "reason": decision.get("reason"),
                             "evidence": decision.get("evidence", {})},
                policy_version="1", disposition="deny" if decision.get("block") else "observe",
            )
            if self.broker.event_store is not None:
                self.broker.event_store.append({
                    "event_id": evidence.evidence_id, "kind": "guard_evidence",
                    "agent_id": evidence.issuer, "task_id": evidence.task_id,
                    "run_id": evidence.run_id, "session_id": evidence.session_id,
                    "payload": evidence.model_dump(mode="json"),
                }, origin="trusted_runtime")
            self.evidence.append(evidence)
