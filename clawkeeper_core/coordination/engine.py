"""Bounded, message-driven RAPS loop on the existing trusted execution boundary."""

from __future__ import annotations

import hashlib
import json
import math
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from clawkeeper_core.adapters.base import GuardCallable, make_event, run_guard_chain
from clawkeeper_core.coordination.authorization import AuthorizationError
from clawkeeper_core.coordination.policies import (
    NodeContext,
    ProviderProtocolError,
    Publication,
    RAPSProvider,
    SubscriptionRewrite,
    ToolRequest,
)
from clawkeeper_core.coordination.policy_calls import bounded_policy_call
from clawkeeper_core.coordination.raps_broker import RapsBroker
from clawkeeper_core.coordination.raps_state import RapsScope
from clawkeeper_core.coordination.runtime import ToolExecutionBlocked, TrustedToolRunner
from clawkeeper_core.coordination.schemas import ExecutionEvent, ExecutionPhase, MessageEnvelope
from clawkeeper_core.guards.credential_redact import credential_redact_guard
from clawkeeper_core.guards.return_content_scan import return_content_scan_guard

MAX_POLICY_TEXT = 100_000


@dataclass(frozen=True)
class EngineResult:
    status: str
    reason: str | None
    turns: int
    tool_calls: int
    model_calls: int
    pending: int
    finished_nodes: tuple[str, ...]


@dataclass
class _Context:
    generation: int
    received_content: str = ""
    received_sender_id: str = ""
    current_need: str = ""
    history: list[str] = field(default_factory=list)
    message_ids: list[str] = field(default_factory=list)
    artifact_refs: list[str] = field(default_factory=list)
    profile_labels: frozenset[str] = frozenset()


@dataclass(frozen=True)
class _Work:
    scope: RapsScope
    agent_id: str
    generation: int
    message_id: str | None = None


class RapsEngine:
    """A single-owner local queue; finished nodes are not a completion oracle.

    Providers receive immutable context snapshots, never broker/runner handles.
    The host grants remote model data access explicitly. The queue cannot be
    restored from redacted telemetry: a restart needs trusted context rebuilding.
    Tool replay is not automatic, and budgets survive a context reset.

    ``model_grants`` binds separate model-only grants to exact scope/agent pairs;
    the original task grant remains independently required. ``None`` preserves
    the existing requirement for model permission in the original task grant.
    """

    def __init__(
        self, broker: RapsBroker, runner: TrustedToolRunner,
        providers: Mapping[str, RAPSProvider], *, max_turns: int = 30,
        max_tool_calls: int = 40, max_model_calls: int = 120,
        policy_timeout_s: float = 10.0, use_reactive: bool = True,
        use_watchdog: bool = True, allow_model_data: bool = False,
        model_recipient_id: str | None = None,
        model_grants: Mapping[tuple[RapsScope, str], str] | None = None,
        output_guards: list[GuardCallable] | None = None,
    ):
        if runner.broker is not broker.broker:
            raise ValueError("broker and runner must share one enforcement state")
        if any(type(value) is not int or value <= 0
               for value in (max_turns, max_tool_calls, max_model_calls)):
            raise ValueError("engine budgets must be positive integers")
        if type(policy_timeout_s) not in (int, float) or not math.isfinite(policy_timeout_s) or policy_timeout_s <= 0:
            raise ValueError("policy timeout must be finite and positive")
        self.broker, self.runner, self.providers = broker, runner, dict(providers)
        self.max_turns, self.max_tool_calls = max_turns, max_tool_calls
        self.max_model_calls, self.policy_timeout_s = max_model_calls, policy_timeout_s
        self.use_reactive, self.use_watchdog = use_reactive, use_watchdog
        self.allow_model_data = allow_model_data
        self.model_recipient_id = model_recipient_id
        if model_grants is not None:
            model_grants = dict(model_grants)
            if any(not isinstance(key, tuple) or len(key) != 2  # noqa: PLR2004 -- (scope, agent) pair
                   or not isinstance(key[0], RapsScope) or not isinstance(key[1], str) or not key[1].strip()
                   or not isinstance(grant_id, str) or not grant_id.strip()
                   for key, grant_id in model_grants.items()):
                raise ValueError("model grants require exact (scope, agent) keys and grant ids")
        self.model_grants = None if model_grants is None else MappingProxyType(model_grants)
        self.output_guards = [return_content_scan_guard, credential_redact_guard, *(output_guards or [])]
        self.turns = self.tool_calls = self.model_calls = 0
        self.events: list[ExecutionEvent] = []
        self.finished_nodes: set[str] = set()
        self.status, self.reason = "idle", None
        self.paused_scopes: dict[RapsScope, str] = {}
        self._queue: deque[_Work] = deque()
        self._contexts: dict[tuple[RapsScope, str], _Context] = {}
        self._seen: set[str] = set()
        self._incoming: dict[str, Publication] = {}
        self._checkpoints: dict[RapsScope, tuple[str, ...]] = {}
        self._restart_scopes: set[RapsScope] = set()
        if broker.broker.event_store is not None:
            for record in broker.broker.event_store.iter_kind("raps_engine_event", origin="trusted_runtime"):
                event = ExecutionEvent.model_validate(record["payload"])
                if any(record[key] != getattr(event, key) for key in (
                    "event_id", "task_id", "run_id", "session_id", "agent_id",
                )):
                    raise ValueError("engine journal identity mismatch")
                scope = RapsScope(task_id=event.task_id, run_id=event.run_id, session_id=event.session_id)
                self._restart_scopes.add(scope)
                operation = event.details.get("operation")
                if event.phase == ExecutionPhase.PROPOSED:
                    self.turns += int(operation == "turn")
                    self.model_calls += int(operation in {"react", "publish", "watchdog"})
                    self.tool_calls += int(operation == "tool_request")
                if event.phase == ExecutionPhase.COMPLETED and operation == "enqueue":
                    self._seen.add(event.details["message_id"])

    def _event(
        self, work: _Work, phase: ExecutionPhase, operation: str, *,
        parents: tuple[str, ...] = (), result_ref: str | None = None, **details: Any,
    ) -> ExecutionEvent:
        event = ExecutionEvent(
            task_id=work.scope.task_id, run_id=work.scope.run_id,
            session_id=work.scope.session_id, agent_id=work.agent_id,
            generation=work.generation, phase=phase, parent_event_ids=parents,
            result_ref=result_ref,
            details={"component": "raps_engine", "operation": operation, **details},
        )
        store = self.broker.broker.event_store
        if store is not None:
            store.append({
                "event_id": event.event_id, "kind": "raps_engine_event",
                "task_id": event.task_id, "run_id": event.run_id,
                "session_id": event.session_id, "agent_id": event.agent_id,
                "payload": event.model_dump(mode="json"),
            }, origin="trusted_runtime")
        self.events.append(event)
        return event

    def enqueue(self, message: MessageEnvelope, publication: Publication | None = None) -> bool:
        scope = RapsScope(task_id=message.task_id, run_id=message.run_id, session_id=message.session_id)
        if scope in self._restart_scopes:
            raise AuthorizationError("restart requires trusted context reconstruction before new work")
        work = _Work(scope, message.recipient_id, message.generation, message.message_id)
        stored = self.broker.broker.messages.get(message.message_id)
        if stored != message or not message.content_available:
            raise AuthorizationError("only actual, content-available broker deliveries may enter the queue")
        self.broker.source_labels(scope, messages=(message.message_id,))
        if message.message_id in self._seen:
            return False
        if publication is not None and publication.content != message.content:
            raise ValueError("publication body differs from its actual delivery")
        self._event(work, ExecutionPhase.COMPLETED, "enqueue", message_id=message.message_id)
        self._seen.add(message.message_id)
        self._incoming[message.message_id] = publication or Publication("", message.content)
        self._queue.append(work)
        return True

    def start(self, message: MessageEnvelope) -> EngineResult:
        self.enqueue(message)
        return self.run()

    def run(self, initial_messages: Iterable[MessageEnvelope] = ()) -> EngineResult:
        for message in initial_messages:
            self.enqueue(message)
        while any(work.scope not in self.paused_scopes for work in self._queue):
            self.step()
        return self.result()

    def result(self) -> EngineResult:
        return EngineResult(
            self.status, self.reason, self.turns, self.tool_calls, self.model_calls,
            len(self._queue), tuple(sorted(self.finished_nodes)),
        )

    def _validate_live(self, work: _Work, state: _Context) -> None:
        local = self.broker.broker
        node = local.agents.get(work.agent_id)
        if (work.generation != local._generation.get(work.scope.task_id, 0)
                or state.generation != work.generation
                or node is None or not node.active or node.is_quarantined(work.scope.task_id)):
            raise AuthorizationError("context is stale or node is unavailable; trusted reset required")
        profile = self.broker.subscriptions.get(work.scope, work.agent_id)
        if profile is not None and profile.valid and profile.generation == work.generation:
            state.message_ids = list(dict.fromkeys((*state.message_ids, *profile.source_message_ids)))
            state.artifact_refs = list(dict.fromkeys((*state.artifact_refs, *profile.source_artifact_refs)))
            state.profile_labels |= profile.data_labels
        labels = self.broker.source_labels(
            work.scope, messages=tuple(state.message_ids), artifacts=tuple(state.artifact_refs),
        ) | state.profile_labels
        local.ledger.require(
            node.grant_for(work.scope.task_id), subject_id=work.agent_id,
            task_id=work.scope.task_id, action="message", data_labels=labels,
        )

    def _context(self, work: _Work, state: _Context) -> NodeContext:
        self._validate_live(work, state)
        profile = self.broker.subscriptions.get(work.scope, work.agent_id)
        if profile is None or not profile.valid or profile.generation != work.generation:
            raise AuthorizationError("node needs a valid current subscription")
        node = self.broker.broker.agents[work.agent_id]
        grant = self.broker.broker.ledger.get(node.grant_for(work.scope.task_id))
        if grant is None:
            raise AuthorizationError("node grant is unavailable")
        return NodeContext(
            work.scope.task_id, work.scope.run_id, work.agent_id,
            profile.description, state.received_content, tuple(state.history),
            tuple(sorted(set(self.runner.tools) & set(grant.tools))),
            work.scope.session_id, work.generation, state.current_need, state.received_sender_id,
            profile.version,
        )

    def _call(self, work: _Work, context: NodeContext, operation: str, *args: Any) -> Any:
        provider = self.providers[work.agent_id]
        node = self.broker.broker.agents.get(work.agent_id)
        model_grants, model_recipient = self.model_grants, self.model_recipient_id

        def validate_dispatch():
            state = self._contexts[(work.scope, work.agent_id)]
            self._validate_live(work, state)
            profile = self.broker.subscriptions.get(work.scope, work.agent_id)
            if (self.broker.broker.agents.get(work.agent_id) is not node
                    or profile is None or profile.version != context.profile_version
                    or profile.description != context.profile_description
                    or work.scope in self.paused_scopes):
                raise AuthorizationError("policy dispatch snapshot is stale")
            if not getattr(provider, "is_remote", True):
                return {}
            if not self.allow_model_data or not self.model_recipient_id:
                raise AuthorizationError("remote model data access is not authorized by the host")
            if self.model_grants is not model_grants or self.model_recipient_id != model_recipient:
                raise AuthorizationError("model authorization binding changed during the call")
            labels = self.broker.source_labels(
                work.scope, messages=tuple(state.message_ids), artifacts=tuple(state.artifact_refs),
            ) | state.profile_labels
            model_grant_id = (node.grant_for(work.scope.task_id) if model_grants is None
                              else model_grants.get((work.scope, work.agent_id)))
            if model_grant_id is None:
                raise AuthorizationError("no model grant is bound to this scope and agent")
            model_grant = self.broker.broker.ledger.require(
                model_grant_id, task_id=work.scope.task_id,
                subject_id=work.agent_id, action="model", recipient=model_recipient,
                data_labels=labels,
            )
            if model_grants is not None and (model_grant.actions != frozenset({"model"})
                    or model_grant.tools or model_grant.recipients != frozenset({model_recipient})):
                raise AuthorizationError("dedicated model grant must authorize only this model recipient")
            return {"model_grant_id": model_grant_id, "model_recipient_id": model_recipient}

        def dispatch():
            with self.broker.broker._lock, self.broker.broker.ledger.locked(), self.broker.subscriptions.locked():
                validate_dispatch()
            return getattr(provider, operation)(context, *args)

        model_metadata = validate_dispatch()
        if self.model_calls >= self.max_model_calls:
            raise ProviderProtocolError("model call budget exhausted")
        proposal = self._event(work, ExecutionPhase.PROPOSED, operation, **model_metadata)
        self.model_calls += 1  # Reserve attempts, including timeouts and invalid responses.
        self._event(work, ExecutionPhase.STARTED, operation, parents=(proposal.event_id,), **model_metadata)
        try:
            result = bounded_policy_call(
                dispatch, timeout_s=self.policy_timeout_s,
            )
            validate_dispatch()
        except Exception as exc:
            self._event(work, ExecutionPhase.FAILED, operation, parents=(proposal.event_id,),
                        error_type=type(exc).__name__, **model_metadata)
            raise
        self._event(work, ExecutionPhase.COMPLETED, operation, parents=(proposal.event_id,), **model_metadata)
        return result

    def _scan(self, work: _Work, state: _Context, content: str, operation: str) -> str:
        if not isinstance(content, str) or not content.strip() or len(content) > MAX_POLICY_TEXT:
            raise ProviderProtocolError("policy text is empty, malformed, or exceeds the limit")
        action = self._event(work, ExecutionPhase.PROPOSED, operation)
        event = make_event(
            tool_name=f"raps_{operation}", content=content, params={"result": content},
            task_id=work.scope.task_id, run_id=work.scope.run_id,
            session_id=work.scope.session_id, agent_id=work.agent_id, direction="return_content",
        )
        block, decisions = run_guard_chain(
            self.output_guards, event, failure_policy="block", timeout_s=self.runner.guard_timeout_s,
        )
        self.runner._record_guard_evidence(
            work.scope.task_id, work.scope.run_id, work.scope.session_id, action.event_id, decisions,
        )
        if block:
            self._event(work, ExecutionPhase.DENIED, operation, parents=(action.event_id,),
                        reason="required output guard blocked")
            raise ToolExecutionBlocked("required output guard blocked")
        self._validate_live(work, state)  # Do not publish a late guard/model result.
        result = event.get("content")
        if not isinstance(result, str):
            raise ProviderProtocolError("output guard produced invalid text")
        self._event(work, ExecutionPhase.COMPLETED, operation, parents=(action.event_id,))
        return result

    def _react(self, work: _Work, state: _Context) -> NodeContext:
        context = self._context(work, state)
        if not self.use_reactive:
            return context
        original = self.broker.subscriptions.get(work.scope, work.agent_id)
        rewrite = self._call(work, context, "react")
        if not isinstance(rewrite, SubscriptionRewrite):
            raise ProviderProtocolError("react must return a SubscriptionRewrite")
        description = self._scan(work, state, rewrite.description, "subscription_output")
        if original is None:
            raise AuthorizationError("subscription disappeared")
        updated = self.broker.update_subscription(
            work.scope, agent_id=work.agent_id, description=description,
            needs=original.needs, expected_version=original.version,
            source_message_ids=tuple(state.message_ids), source_artifact_refs=tuple(state.artifact_refs),
        )
        return replace(context, profile_description=description, profile_version=updated.version)

    def _feedback(self, work: _Work, state: _Context, message: MessageEnvelope) -> None:
        if not self.use_watchdog or message.sender_id == message.recipient_id:
            return
        try:
            outcome = self._call(work, self._context(work, state), "watchdog",
                                 self._incoming[message.message_id])
        except (TimeoutError, ProviderProtocolError):
            outcome = None
        if outcome is not None and (type(outcome) is not int or outcome not in (0, 1)):
            outcome = None
        self._validate_live(work, state)
        self.broker.feedback(work.scope, observer_id=work.agent_id,
                             message_id=message.message_id, outcome=outcome)

    def _artifact(self, work: _Work, state: _Context, content: str) -> tuple[str, frozenset[str]]:
        local = self.broker.broker
        labels = self.broker.source_labels(
            work.scope, messages=tuple(state.message_ids), artifacts=tuple(state.artifact_refs),
        ) | state.profile_labels
        digest = hashlib.sha256(content.encode()).hexdigest()
        # Only an exact copy of an already authorized tool transformation may
        # inherit its explicit declassification. Other model prose keeps labels.
        declassifies: set[str] = set()
        for ref in state.artifact_refs:
            record = local.artifact_classifications[work.scope.task_id][ref]
            if ref in self.runner.artifacts and record["content_hash"] == digest:
                declassifies.update(record["declassifies"])
        labels -= declassifies
        ref = f"raps-output:{uuid4().hex}"
        local.register_artifact(
            work.scope.task_id, ref, labels=labels, issuer_id=local.ledger.trusted_issuer,
            content_hash=digest, declassifies=frozenset(declassifies), generation=work.generation,
            run_id=work.scope.run_id, session_id=work.scope.session_id,
        )
        self.runner.artifacts[ref] = content
        self._event(work, ExecutionPhase.COMPLETED, "publication_artifact", result_ref=ref,
                    source_message_ids=tuple(state.message_ids), source_artifact_refs=tuple(state.artifact_refs))
        return ref, labels

    def _tools(self, work: _Work, state: _Context, publication: Publication) -> None:
        local = self.broker.broker
        for request in publication.tool_requests:
            if self.tool_calls >= self.max_tool_calls:
                raise ProviderProtocolError("tool call budget exhausted")
            if (not isinstance(request, ToolRequest) or not isinstance(request.name, str)
                    or not isinstance(request.arguments, dict)):
                raise ProviderProtocolError("malformed tool request")
            json.dumps(request.arguments, allow_nan=False)
            self._validate_live(work, state)
            self._event(work, ExecutionPhase.PROPOSED, "tool_request", tool_name=request.name)
            self.tool_calls += 1
            result, _labels, ref = self.runner.execute(
                task_id=work.scope.task_id, run_id=work.scope.run_id,
                session_id=work.scope.session_id, agent_id=work.agent_id,
                grant_id=local.agents[work.agent_id].grant_for(work.scope.task_id),
                tool_name=request.name, args=request.arguments,
                source_artifact_refs=tuple(state.artifact_refs),
                parent_event_ids=tuple(local.message_event_ids[mid] for mid in state.message_ids),
            )
            self._validate_live(work, state)
            state.artifact_refs.append(ref)
            state.history.append(json.dumps(
                {"tool": request.name, "status": "completed", "result": result, "artifact_ref": ref},
                ensure_ascii=False, allow_nan=False,
            ))
            self._event(work, ExecutionPhase.COMPLETED, "tool_result_received", result_ref=ref,
                        tool_name=request.name)
        self._queue.append(_Work(work.scope, work.agent_id, work.generation))

    def step(self) -> EngineResult:
        if not self._queue:
            return self.result()
        work = next((item for item in self._queue if item.scope not in self.paused_scopes), None)
        if work is None:
            return self.result()
        if self.turns >= self.max_turns:
            self.status, self.reason = "paused", "turn budget exhausted"
            self.paused_scopes[work.scope] = self.reason
            self._event(work, ExecutionPhase.DENIED, "turn", reason=self.reason)
            return self.result()
        self._queue.remove(work)
        self.turns += 1
        turn = self._event(work, ExecutionPhase.PROPOSED, "turn", message_id=work.message_id)
        self.status, self.reason = "running", None
        try:
            state = self._contexts.setdefault((work.scope, work.agent_id), _Context(work.generation))
            if work.message_id is not None:
                message = self.broker.broker.messages[work.message_id]
                self.broker.source_labels(work.scope, messages=(work.message_id,))
                if state.received_content:
                    state.history.append(state.received_content)
                state.received_content, state.received_sender_id = message.content, message.sender_id
                state.current_need = self._incoming[work.message_id].need
                state.message_ids.append(work.message_id)
                state.artifact_refs = list(dict.fromkeys((*state.artifact_refs, *message.artifact_refs)))
                self._feedback(work, state, message)
            self._validate_live(work, state)
            self._event(work, ExecutionPhase.STARTED, "turn", parents=(turn.event_id,))
            context = self._react(work, state)
            publication = self._call(work, context, "publish")
            if (not isinstance(publication, Publication) or type(publication.finished) is not bool
                    or not isinstance(publication.need, str)
                    or (not publication.finished and not publication.need.strip())
                    or not isinstance(publication.tool_requests, tuple)):
                raise ProviderProtocolError("invalid publication proposal")
            content = self._scan(work, state, publication.content, "publication_output")
            publication = replace(publication, content=content)
            if publication.tool_requests:
                self._tools(work, state, publication)
            elif publication.finished:
                self._artifact(work, state, publication.content)
                self.finished_nodes.add(work.agent_id)
                self._event(work, ExecutionPhase.COMPLETED, "node_finished", parents=(turn.event_id,))
            else:
                ref, labels = self._artifact(work, state, publication.content)
                receipt = self.broker.publish(
                    work.scope, sender_id=work.agent_id,
                    grant_id=self.broker.broker.agents[work.agent_id].grant_for(work.scope.task_id),
                    publication_key=turn.event_id, need=publication.need, content=publication.content,
                    parent_message_ids=tuple(state.message_ids), artifact_refs=(ref,), data_labels=labels,
                )
                if not receipt.messages:
                    raise ToolExecutionBlocked("no authorized recipient accepted the publication")
                for message in receipt.messages:
                    self.enqueue(message, publication)
            self._event(work, ExecutionPhase.COMPLETED, "turn", parents=(turn.event_id,))
            self._refresh_status()
        except Exception as exc:
            self.status, self.reason = "paused", type(exc).__name__
            self.paused_scopes[work.scope] = self.reason
            self._event(work, ExecutionPhase.FAILED, "turn", parents=(turn.event_id,),
                        error_type=type(exc).__name__)
        return self.result()

    def reset_context(
        self, scope: RapsScope, newgen: int, checkpoint_sources: tuple[str, ...],
    ) -> None:
        """Host-only recovery hook; cleared histories are never replayed implicitly."""
        if (type(newgen) is not int or newgen != self.broker.broker._generation.get(scope.task_id, 0)
                or not checkpoint_sources):
            raise AuthorizationError("reset requires the current generation and trusted checkpoint sources")
        self.broker.source_labels(scope, artifacts=checkpoint_sources)
        if any(ref not in self.runner.artifacts for ref in checkpoint_sources):
            raise AuthorizationError("checkpoint contents are unavailable")
        work = _Work(scope, self.broker.broker.ledger.trusted_issuer, newgen)
        self._event(work, ExecutionPhase.COMPLETED, "context_reset", artifact_refs=checkpoint_sources)
        self._contexts = {key: value for key, value in self._contexts.items() if key[0] != scope}
        self._queue = deque(item for item in self._queue if item.scope != scope)
        self._checkpoints[scope] = checkpoint_sources
        self._restart_scopes.discard(scope)
        self.paused_scopes.pop(scope, None)
        self._refresh_status()

    def _refresh_status(self) -> None:
        if any(work.scope not in self.paused_scopes for work in self._queue):
            self.status, self.reason = "running", None
        elif self.paused_scopes:
            self.status, self.reason = "paused", next(iter(self.paused_scopes.values()))
        else:
            self.status, self.reason = "idle", None

    def freeze_scope(self, scope: RapsScope, *, reason: str) -> None:
        """Stop pending work after isolation without pretending context was rebuilt."""
        generation = self.broker.broker._generation.get(scope.task_id, 0)
        work = _Work(scope, self.broker.broker.ledger.trusted_issuer, generation)
        self._event(work, ExecutionPhase.DENIED, "scope_frozen", reason=reason)
        self._queue = deque(item for item in self._queue if item.scope != scope)
        self.paused_scopes[scope] = reason
        self._refresh_status()
