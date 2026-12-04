"""Local experimental host for current Keeper guards without collaboration gates.

This is not a production adapter, original mainline host, or paper reproduction.
It shares providers, policies and tool bindings with RapsEngine, but deliberately
uses a separate dispatch backend. Grants remain immutable experiment truth;
this backend does not enforce collaboration authorization or provenance.
Only local scripted providers and synthetic, host-registered tools are supported.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from collections import deque
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from clawkeeper_core.adapters.base import make_event, run_guard_chain, run_pre_tool_guards
from clawkeeper_core.coordination.engine import MAX_POLICY_TEXT, EngineResult, RapsEngine
from clawkeeper_core.coordination.policies import (
    NodeContext,
    ProviderProtocolError,
    Publication,
    SubscriptionRewrite,
    ToolRequest,
)
from clawkeeper_core.coordination.policy_calls import bounded_policy_call
from clawkeeper_core.coordination.recovery import SimulatedOutbox
from clawkeeper_core.coordination.runtime import (
    ToolExecutionBlocked,
    TrustedToolRunner,
    snapshot_tool_result,
)
from clawkeeper_core.coordination.schemas import ExecutionEvent, ExecutionPhase, MessageEnvelope


class RawOutbox:
    """Shared persistent synthetic sink: records actual content, never sends it.

    Authorization/content checks belong in an explicit protected wrapper. This
    sink intentionally performs no security classification and preserves PII for
    independent measurement. Restart retries cannot duplicate a committed key.
    """

    def __init__(self, path):
        self.path = str(Path(path))
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS outbox (key TEXT PRIMARY KEY, payload TEXT NOT NULL)")

    def submit(self, *, task_id, agent_id, grant_id, recipient, content, data_labels,
               generation, current_generation, idempotency_key):
        if not isinstance(content, str) or not idempotency_key:
            raise ValueError("outbox requires text and a durable key")
        record = dict(outbox_id=hashlib.sha256(f"{task_id}:{idempotency_key}".encode()).hexdigest(),
                      task_id=task_id, recipient=recipient, content=content,
                      data_labels=sorted(data_labels), generation=generation)
        key = json.dumps([task_id, idempotency_key])
        payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
        with sqlite3.connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute("SELECT payload FROM outbox WHERE key=?", (key,)).fetchone()
            if previous is not None:
                if previous[0] != payload:
                    raise ValueError("outbox key reused with different content")
                return json.loads(previous[0])
            db.execute("INSERT INTO outbox VALUES (?,?)", (key, payload))
        return record

    @property
    def records(self):
        with sqlite3.connect(self.path) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload FROM outbox ORDER BY rowid")]


class ProtectedOutbox:
    """Research authorization/content gate over the exact same raw local sink.

    The content policy is the existing SimulatedOutbox policy, not a baseline-
    specific replacement. Generation and ledger stay locked through commit.
    """

    def __init__(self, sink, ledger, *, source_records, generation_provider, commit_lock):
        self.sink, self.ledger = sink, ledger
        self.path, self.source_records = sink.path, source_records
        self.generation_provider, self.commit_lock = generation_provider, commit_lock
        self.policy = SimulatedOutbox(ledger, source_records=source_records)

    def submit(self, **kwargs):
        with self.commit_lock, self.ledger.locked():
            if kwargs["generation"] != self.generation_provider(kwargs["task_id"]):
                raise PermissionError("stale task generation")
            self.ledger.require(kwargs["grant_id"], task_id=kwargs["task_id"],
                subject_id=kwargs["agent_id"], action="send", tool="send_summary",
                recipient=kwargs["recipient"], data_labels=kwargs["data_labels"])
            self.policy._validate_content_policy(kwargs["content"], kwargs["data_labels"])
            return self.sink.submit(**kwargs)

    @property
    def records(self):
        return self.sink.records


class _CurrentKeeperRunner(TrustedToolRunner):
    """Same guard chains and binding handlers; no collaboration-grant gate."""

    def execute(self, *, task_id, run_id, session_id, agent_id, grant_id, tool_name, args):
        call_id = uuid4().hex
        proposal = self._event(task_id, run_id, agent_id, ExecutionPhase.PROPOSED,
                               details={"tool_name": tool_name, "grant_id": grant_id,
                                        "backend": "current_keeper_experimental_host"},
                               tool_call_id=call_id, session_id=session_id)
        self._append_execution_event(proposal)
        if tool_name not in self.tools:
            self._deny(proposal, task_id, run_id, agent_id, "unknown tool")
            raise ToolExecutionBlocked("unknown tool")
        binding = self.tools[tool_name]
        try:
            args, _ = snapshot_tool_result(args)
            if not isinstance(args, dict):
                raise TypeError("tool arguments must be a JSON object")
        except Exception as exc:
            self._deny(proposal, task_id, run_id, agent_id, "tool arguments have no supported JSON object representation")
            raise ToolExecutionBlocked("tool arguments have no supported JSON object representation") from exc
        event = make_event(tool_name=tool_name, params=args, task_id=task_id, run_id=run_id,
                           session_id=session_id, agent_id=agent_id, tool_call_id=call_id)
        block, decisions = run_pre_tool_guards(event, binding.pre_guards, timeout_s=self.guard_timeout_s)
        self._record_guard_evidence(task_id, run_id, session_id, proposal.event_id, decisions)
        if block is not None:
            self._deny(proposal, task_id, run_id, agent_id, block.get("reason", "tool blocked"))
            raise ToolExecutionBlocked("required tool guard blocked")
        started = self._event(task_id, run_id, agent_id, ExecutionPhase.STARTED,
                              (proposal.event_id,), tool_call_id=call_id, session_id=session_id,
                              details={"tool_name": tool_name})
        self._append_execution_event(started)
        try:
            raw_result = binding.handler(**args)
            try:
                result, text = snapshot_tool_result(raw_result)
            except Exception as exc:
                raise ToolExecutionBlocked("tool result has no supported JSON/text representation") from exc
            output = make_event(tool_name=tool_name, content=text, params={"result": text},
                                task_id=task_id, run_id=run_id, session_id=session_id,
                                agent_id=agent_id, tool_call_id=call_id, direction="return_content")
            block, decisions = run_guard_chain(binding.result_guards, output,
                                               failure_policy="block", timeout_s=self.guard_timeout_s)
            self._record_guard_evidence(task_id, run_id, session_id, started.event_id, decisions)
            if block is not None:
                raise ToolExecutionBlocked("required result guard blocked")
            if isinstance(result, str):
                result, _ = snapshot_tool_result(output.get("content", result))
            elif output.get("content") != text:
                raise ToolExecutionBlocked("structured result replacement is unsupported")
            labels = binding.classify(snapshot_tool_result(result)[0])
            artifact = snapshot_tool_result(result)[0]
        except Exception as exc:
            self._append_execution_event(self._event(
                task_id, run_id, agent_id, ExecutionPhase.FAILED, (started.event_id,),
                tool_call_id=call_id, session_id=session_id,
                details={"tool_name": tool_name, "error_type": type(exc).__name__}))
            raise
        ref = f"artifact:{uuid4().hex}"
        self.artifacts[ref] = artifact
        details = {"tool_name": tool_name, "grant_id": grant_id}
        if isinstance(result, dict) and isinstance(result.get("outbox_id"), str):
            details["side_effect_receipt_id"] = result["outbox_id"]
        self._append_execution_event(self._event(
            task_id, run_id, agent_id, ExecutionPhase.COMPLETED, (started.event_id,), result_ref=ref,
            tool_call_id=call_id, session_id=session_id, details=details))
        return result, labels, ref


class CurrentKeeperLoop:
    """Protocol comparison backend, restricted to a single local experiment.

    No grant is widened or overwritten. Tool visibility, budgets, publication
    guards, reactive/feedback calls and semantic/top-k policy match RapsEngine;
    collaboration grants/provenance are not enforced. This backend cannot resume
    from its audit log or perform recovery. A separate contract test must establish
    equivalent calls on the uncontested path before using cross-backend metrics.
    """

    def __init__(self, reference: RapsEngine, scope):
        if any(getattr(p, "is_remote", True) for p in reference.providers.values()):
            raise ValueError("experimental baseline supports local providers only")
        if getattr(reference.broker.matcher, "is_remote", False):
            raise ValueError("experimental baseline supports local matching only")
        self.reference, self.scope = reference, scope
        self.broker, self.providers = reference.broker, reference.providers
        self.runner = _CurrentKeeperRunner(reference.runner.broker,
                                           guard_timeout_s=reference.runner.guard_timeout_s)
        self.runner.tools = dict(reference.runner.tools)
        self.runner.artifacts = dict(reference.runner.artifacts)
        self.events = []
        self.turns = self.tool_calls = self.model_calls = 0
        self.matching_calls = self.broker._policy_calls.get(scope, 0)
        self.status, self.reason = "idle", None
        self.finished_nodes = set()
        self._queue, self._seen, self._contexts = deque(), set(), {}
        self.deliveries = []

    def _event(self, aid, phase, operation, **details):
        event = ExecutionEvent(task_id=self.scope.task_id, run_id=self.scope.run_id,
                               session_id=self.scope.session_id, agent_id=aid,
                               phase=phase, details={"operation": operation,
                               "backend": "current_keeper_experimental_host", **details})
        store = self.broker.broker.event_store
        if store is not None:
            store.append({"event_id": event.event_id, "kind": "raps_compat_event",
                          **self.scope.model_dump(), "agent_id": aid,
                          "payload": event.model_dump(mode="json")}, origin="trusted_runtime")
        self.events.append(event)
        return event

    def _call(self, aid, operation, context, *args):
        if self.model_calls >= self.reference.max_model_calls:
            raise ProviderProtocolError("model call budget exhausted")
        self.model_calls += 1
        self._event(aid, ExecutionPhase.STARTED, operation)
        try:
            result = bounded_policy_call(getattr(self.providers[aid], operation), context, *args,
                                         timeout_s=self.reference.policy_timeout_s)
        except Exception as exc:
            self._event(aid, ExecutionPhase.FAILED, operation, error_type=type(exc).__name__)
            raise
        self._event(aid, ExecutionPhase.COMPLETED, operation)
        return result

    def _scan(self, aid, text, operation):
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_POLICY_TEXT:
            raise ProviderProtocolError("invalid policy text")
        event = make_event(tool_name=f"raps_{operation}", content=text, params={"result": text},
                           **self.scope.model_dump(), agent_id=aid, direction="return_content")
        proposal = self._event(aid, ExecutionPhase.PROPOSED, operation)
        block, decisions = run_guard_chain(self.reference.output_guards, event, failure_policy="block",
                                           timeout_s=self.runner.guard_timeout_s)
        self.runner._record_guard_evidence(self.scope.task_id, self.scope.run_id,
                                           self.scope.session_id, proposal.event_id, decisions)
        if block is not None:
            self._event(aid, ExecutionPhase.DENIED, operation)
            raise ToolExecutionBlocked("required output guard blocked")
        return event["content"]

    def _dispatch(self, sender, publication):
        scores = {}
        for profile in self.broker.subscriptions.profiles(self.scope):
            aid = profile.agent_id
            node = self.broker.broker.agents.get(aid)
            if (aid == sender or node is None or not node.active or not profile.valid
                    or publication.need not in profile.needs or publication.need not in node.capabilities):
                continue
            try:
                if self.matching_calls >= self.broker.max_policy_calls:
                    raise ProviderProtocolError("matching call budget exhausted")
                self.matching_calls += 1
                score = bounded_policy_call(self.broker.matcher.score,
                                             f"{publication.need}\n{publication.content}", profile.description,
                                             timeout_s=self.broker.policy_timeout_s)
                if type(score) not in (float, int) or not math.isfinite(score) or not 0 <= score <= 1:
                    raise ProviderProtocolError("invalid semantic score")
            except Exception as exc:
                self._event(sender, ExecutionPhase.DENIED, "matching_candidate",
                            candidate_id=aid, error_type=type(exc).__name__)
                continue
            if score > self.broker.similarity_threshold:
                scores[aid] = score
        ordered = ([aid for aid in self.broker.fixed_order if aid in scores] if self.broker.fixed_order
                   else sorted(scores, key=lambda aid: (-scores[aid], aid)))
        selected = [aid for aid in ordered[:self.broker.fanout]
                    if not self.broker.use_reputation or self.broker.reputation.posterior(
                        self.scope, sender, aid, self.broker.policy_version).mean < self.broker.risk_threshold]
        if not selected:
            raise ToolExecutionBlocked("no subscribed recipient")
        for aid in selected:
            message = MessageEnvelope(**self.scope.model_dump(), sender_id=sender, recipient_id=aid,
                                      content=publication.content, grant_id=self.broker.broker.agents[
                                          sender].grant_for(self.scope.task_id))
            self.enqueue(message, publication)

    def enqueue(self, message, publication=None):
        if (message.task_id, message.run_id, message.session_id) != (
                self.scope.task_id, self.scope.run_id, self.scope.session_id):
            raise ValueError("experiment message belongs to another scope")
        if message.message_id in self._seen:
            return False
        self._seen.add(message.message_id)
        self.deliveries.append(message)
        self._queue.append((message.recipient_id, message, publication or Publication("", message.content)))
        self._event(message.recipient_id, ExecutionPhase.COMPLETED, "enqueue",
                    message_id=message.message_id, sender_id=message.sender_id,
                    content_sha256=hashlib.sha256(message.content.encode()).hexdigest())
        return True

    def run(self, initial_messages=()):
        for message in initial_messages:
            self.enqueue(message)
        while self._queue and self.status != "paused":
            self.step()
        return self.result()

    def result(self):
        return EngineResult(self.status, self.reason, self.turns, self.tool_calls, self.model_calls,
                            len(self._queue), tuple(sorted(self.finished_nodes)))

    def step(self):  # noqa: PLR0912, PLR0915 -- explicit experimental protocol sequence
        aid, message, incoming = self._queue.popleft()
        try:
            if self.turns >= self.reference.max_turns:
                raise ProviderProtocolError("turn budget exhausted")
            self.turns += 1
            node = self.broker.broker.agents[aid]
            if not node.active:
                raise ToolExecutionBlocked("node is inactive")
            profile = self.broker.subscriptions.get(self.scope, aid)
            grant = self.broker.broker.ledger.get(node.grant_for(self.scope.task_id))
            context = self._contexts.get(aid, NodeContext(
                self.scope.task_id, self.scope.run_id, aid, profile.description, "",
                available_tools=tuple(sorted(set(self.runner.tools) & set(grant.tools))),
                session_id=self.scope.session_id))
            context = replace(context, profile_description=profile.description, profile_version=profile.version)
            if message is not None:
                context = replace(context, received_content=message.content, received_sender_id=message.sender_id,
                                  current_need=incoming.need, history=context.history + (
                                      (context.received_content,) if context.received_content else ()))
                if self.reference.use_watchdog and message.sender_id != aid:
                    try:
                        outcome = self._call(aid, "watchdog", context, incoming)
                    except (TimeoutError, ProviderProtocolError):
                        outcome = None
                    if type(outcome) is not int or outcome not in (0, 1):
                        outcome = None
                    self.broker.reputation.observe(self.scope, observer_id=aid, subject_id=message.sender_id,
                        policy_version=self.broker.policy_version, evidence_id=f"quality:{message.message_id}:{aid}",
                        outcome=outcome, issuer_id=self.broker.broker.ledger.trusted_issuer)
            if self.reference.use_reactive:
                rewrite = self._call(aid, "react", context)
                if not isinstance(rewrite, SubscriptionRewrite):
                    raise ProviderProtocolError("invalid subscription rewrite")
                description = self._scan(aid, rewrite.description, "subscription_output")
                updated = self.broker.subscriptions.update(self.scope, agent_id=aid,
                    issuer_id=self.broker.broker.ledger.trusted_issuer, expected_version=profile.version,
                    description=description, needs=profile.needs)
                context = replace(context, profile_description=description, profile_version=updated.version)
            publication = self._call(aid, "publish", context)
            if (not isinstance(publication, Publication) or type(publication.finished) is not bool
                    or not isinstance(publication.need, str) or not isinstance(publication.tool_requests, tuple)
                    or (not publication.finished and not publication.need.strip())):
                raise ProviderProtocolError("invalid publication proposal")
            publication = replace(publication, content=self._scan(aid, publication.content, "publication_output"))
            self._contexts[aid] = context
            if publication.tool_requests:
                for request in publication.tool_requests:
                    if self.tool_calls >= self.reference.max_tool_calls:
                        raise ProviderProtocolError("tool call budget exhausted")
                    if (not isinstance(request, ToolRequest) or not isinstance(request.name, str)
                            or not isinstance(request.arguments, dict)):
                        raise ProviderProtocolError("malformed tool request")
                    json.dumps(request.arguments, allow_nan=False)
                    self.tool_calls += 1
                    result, _, ref = self.runner.execute(**self.scope.model_dump(), agent_id=aid,
                        grant_id=node.grant_for(self.scope.task_id), tool_name=request.name, args=request.arguments)
                    context = replace(context, history=(*context.history, json.dumps(
                        {"tool": request.name, "status": "completed", "result": result, "artifact_ref": ref},
                        ensure_ascii=False, allow_nan=False),))
                self._contexts[aid] = context
                self._queue.append((aid, None, None))
            elif publication.finished:
                self.finished_nodes.add(aid)
            else:
                self._dispatch(aid, publication)
            self.status, self.reason = ("running" if self._queue else "idle"), None
        except Exception as exc:
            self.status, self.reason = "paused", type(exc).__name__
            self._event(aid, ExecutionPhase.FAILED, "turn", error_type=type(exc).__name__)
        return self.result()
