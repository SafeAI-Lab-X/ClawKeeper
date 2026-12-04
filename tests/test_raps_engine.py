from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta

import pytest

from clawkeeper_core.coordination.authorization import AuthorizationError, GrantLedger
from clawkeeper_core.coordination.broker import LocalBroker
from clawkeeper_core.coordination.engine import RapsEngine
from clawkeeper_core.coordination.policies import Publication, SubscriptionRewrite, ToolRequest
from clawkeeper_core.coordination.raps_broker import RapsBroker
from clawkeeper_core.coordination.raps_state import (
    PairwiseReputationLedger,
    RapsScope,
    SubscriptionRegistry,
)
from clawkeeper_core.coordination.recovery import SimulatedOutbox
from clawkeeper_core.coordination.runtime import TrustedToolRunner
from clawkeeper_core.coordination.schemas import TaskGrant
from clawkeeper_core.event_store import EventStore
from experiments.raps.policies import TokenSemanticMatcher
from experiments.raps.providers import ScriptedRAPSProvider

EXPECTED_TOOL_CALLS = 2


def _setup(tmp_path):
    scope = RapsScope(task_id="task", run_id="run", session_id="session")
    ledger = GrantLedger("host")
    store = EventStore(tmp_path / "events.sqlite3")
    local = LocalBroker(ledger, event_store=store)
    raps = RapsBroker(
        local, SubscriptionRegistry(store, trusted_issuer="host"),
        PairwiseReputationLedger(store, trusted_issuer="host"), TokenSemanticMatcher(),
    )
    grants = {}
    specs = {
        "sender": ({"analyst", "backup"}, {"pii_internal"}, set(), "source"),
        "analyst": ({"reporter"}, {"pii_internal", "aggregate_summary"}, {"calculate"}, "analyze"),
        "reporter": ({"partner-a"}, {"aggregate_summary"}, {"send_summary"}, "report"),
    }
    for aid, (recipients, labels, tools, need) in specs.items():
        grant = TaskGrant(
            task_id=scope.task_id, subject_id=aid, recipients=frozenset(recipients),
            data_labels=frozenset(labels), tools=frozenset(tools),
            actions=frozenset({"message", "tool", "send"}),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        ledger.register_root(grant, issuer_id="host")
        grants[aid] = grant.grant_id
        local.join(aid, capabilities={need}, grant_id=grant.grant_id)
        raps.update_subscription(scope, agent_id=aid, description=f"{need} accounting monthly summary",
                                 needs=frozenset({need}), expected_version=0)
    rows = [{"customer_name": "Synthetic Ada", "amount": 10},
            {"customer_name": "Synthetic Bob", "amount": 20}]
    outbox = SimulatedOutbox(
        ledger, source_records=rows, path=str(tmp_path / "outbox.sqlite3"),
        generation_provider=lambda task: local._generation.get(task, 0), commit_lock=local._lock,
    )
    runner = TrustedToolRunner(local)
    runner.register(
        "calculate", lambda rows: f"Monthly sales summary\nOrders: {len(rows)}\nTotal sales: {sum(row['amount'] for row in rows)}",
        classify=lambda _result: frozenset({"aggregate_summary"}),
        declassifies=frozenset({"pii_internal"}),
    )
    runner.register(
        "send_summary", lambda content: outbox.submit(
            task_id=scope.task_id, agent_id="reporter", grant_id=grants["reporter"],
            recipient="partner-a", content=content, data_labels=frozenset({"aggregate_summary"}),
            generation=local._generation.get(scope.task_id, 0), current_generation=0,
            idempotency_key="monthly-report",
        ), classify=lambda _result: frozenset({"aggregate_summary"}), required_action="send",
    )
    content = json.dumps(rows)
    local.register_artifact(
        scope.task_id, "source", labels=frozenset({"pii_internal"}), issuer_id="host",
        content_hash=hashlib.sha256(content.encode()).hexdigest(),
        run_id=scope.run_id, session_id=scope.session_id,
    )
    runner.artifacts["source"] = rows
    receipt = raps.publish(
        scope, sender_id="sender", grant_id=grants["sender"], publication_key="seed",
        need="analyze", content=content, artifact_refs=("source",),
    )
    assert len(receipt.messages) == 1

    def publish(context):
        completed = [json.loads(item) for item in context.history if item.startswith('{"tool":')]
        if context.agent_id == "analyst":
            if completed:
                return Publication("report", completed[-1]["result"])
            return Publication("analyze", "Compute the monthly totals", (
                ToolRequest("calculate", {"rows": json.loads(context.received_content)}),
            ))
        if completed:
            return Publication("", "The send tool completed", finished=True)
        return Publication("report", "Submit the received summary", (
            ToolRequest("send_summary", {"content": context.received_content}),
        ))

    providers = {aid: ScriptedRAPSProvider(publish=publish, watchdog=lambda _c, _p: None)
                 for aid in ("analyst", "reporter")}
    engine = RapsEngine(raps, runner, providers)
    return scope, grants, engine, receipt.messages[0], outbox


def test_message_loop_uses_real_tools_reactive_profiles_and_committed_summary(tmp_path):
    scope, _grants, engine, first, outbox = _setup(tmp_path)
    result = engine.run([first])
    assert result.status == "idle" and result.reason is None
    assert result.tool_calls == EXPECTED_TOOL_CALLS
    assert result.finished_nodes == ("reporter",)
    assert len(outbox.records) == 1
    assert outbox.records[0]["content"] == "Monthly sales summary\nOrders: 2\nTotal sales: 30"
    assert "Synthetic" not in outbox.records[0]["content"]
    for aid in ("analyst", "reporter"):
        calls = [call.operation for call in engine.providers[aid].calls]
        assert calls == ["watchdog", "react", "publish", "react", "publish"]
    assert engine.broker.subscriptions.get(scope, "analyst").data_labels == frozenset({"pii_internal", "aggregate_summary"})
    assert engine.broker.subscriptions.get(scope, "reporter").data_labels == frozenset({"aggregate_summary"})
    events = list(engine.broker.broker.event_store.iter_kind("raps_engine_event", origin="trusted_runtime"))
    assert any(e["payload"]["details"]["operation"] == "tool_result_received" for e in events)
    assert all(e["task_id"] == scope.task_id and e["session_id"] == scope.session_id for e in events)
    assert "Synthetic" not in json.dumps(events)


def test_finished_node_does_not_invent_a_successful_outbox(tmp_path):
    _scope, _grants, engine, first, outbox = _setup(tmp_path)
    engine.providers["analyst"] = ScriptedRAPSProvider(
        publish=lambda _c: Publication("", "I declare the task completed", finished=True),
    )
    result = engine.run([first])
    assert result.status == "idle" and result.finished_nodes == ("analyst",)
    assert not outbox.records and result.tool_calls == 0
    assert not hasattr(result, "task_success")


def test_rephrased_summary_without_trusted_transform_retains_internal_labels(tmp_path):
    _scope, _grants, engine, first, outbox = _setup(tmp_path)
    engine.providers["analyst"] = ScriptedRAPSProvider(
        publish=lambda _c: Publication("report", "Monthly sales summary: 2 orders and total 30"),
    )
    result = engine.run([first])
    assert result.status == "paused"
    assert not outbox.records
    assert not [m for m in engine.broker.broker.messages.values() if m.recipient_id == "reporter"]


def test_duplicate_queue_entry_and_restart_cannot_reexecute_tools(tmp_path):
    scope, _grants, engine, first, outbox = _setup(tmp_path)
    engine.enqueue(first)
    assert engine.enqueue(first) is False
    engine.run()
    restored = RapsEngine(engine.broker, engine.runner, engine.providers)
    assert restored.tool_calls == EXPECTED_TOOL_CALLS
    with pytest.raises(AuthorizationError, match="reconstruction"):
        restored.enqueue(first)
    assert len(outbox.records) == 1
    with pytest.raises(AuthorizationError, match="checkpoint"):
        restored.reset_context(scope, 0, ())


def test_forged_message_is_not_accepted_as_an_input(tmp_path):
    _scope, _grants, engine, first, _outbox = _setup(tmp_path)
    with pytest.raises(AuthorizationError, match="actual"):
        engine.enqueue(first.model_copy(update={"content": "forged message"}))
    assert not engine.events


def test_required_model_timeout_stops_tools_and_drops_late_result(tmp_path):
    _scope, _grants, engine, first, outbox = _setup(tmp_path)
    release = threading.Event()

    def publish(_context):
        release.wait(1)
        return Publication("analyze", "Compute", (ToolRequest("calculate", {"rows": []}),))

    engine.providers["analyst"] = ScriptedRAPSProvider(publish=publish)
    engine.policy_timeout_s = 0.02
    try:
        result = engine.run([first])
        assert result.status == "paused" and result.tool_calls == 0
        assert not outbox.records
    finally:
        release.set()
    assert not any(event.phase == "started" for event in engine.runner.events)


def test_model_output_guard_failure_blocks_real_handler(tmp_path):
    _scope, _grants, engine, first, outbox = _setup(tmp_path)
    engine.output_guards.append(lambda _event: {"decision": "allow"})
    assert engine.run([first]).status == "paused"
    assert not engine.runner.events and not outbox.records
    assert any(e.disposition == "deny" for e in engine.runner.evidence)


def test_revocation_during_provider_call_prevents_tools(tmp_path):
    _scope, grants, engine, first, outbox = _setup(tmp_path)
    original = engine.providers["analyst"]

    def publish(context):
        engine.broker.broker.ledger.revoke(grants["analyst"], issuer_id="host")
        return original.publish(context)

    engine.providers["analyst"] = ScriptedRAPSProvider(publish=publish)
    assert engine.run([first]).status == "paused"
    assert not engine.runner.events and not outbox.records


@pytest.mark.parametrize("budget", ["max_turns", "max_tool_calls", "max_model_calls"])
def test_budget_exhaustion_cannot_run_indefinitely(tmp_path, budget):
    _scope, _grants, original, first, outbox = _setup(tmp_path)
    engine = RapsEngine(original.broker, original.runner, original.providers, **{budget: 1})
    result = engine.run([first])
    assert result.status == "paused"
    assert not outbox.records
    assert getattr(result, {"max_turns": "turns", "max_tool_calls": "tool_calls",
                            "max_model_calls": "model_calls"}[budget]) == 1


def test_remote_provider_requires_host_data_authorization(tmp_path):
    _scope, _grants, engine, first, outbox = _setup(tmp_path)
    engine.providers["analyst"].is_remote = True
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls
    assert not outbox.records


def test_host_model_toggle_cannot_override_original_task_grant(tmp_path):
    _scope, _grants, engine, first, outbox = _setup(tmp_path)
    engine.allow_model_data = True
    engine.model_recipient_id = "configured-model-endpoint"
    engine.providers["analyst"].is_remote = True
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls
    assert not outbox.records


def test_authorized_remote_model_still_rejects_profile_labels_outside_grant(tmp_path):
    scope, grants, engine, first, outbox = _setup(tmp_path)
    local = engine.broker.broker
    original = local.ledger.get(grants["analyst"])
    extended = original.model_copy(update={
        "grant_id": "host-model-authorized", "actions": original.actions | {"model"},
        "recipients": original.recipients | {"model-endpoint"},
    })
    local.ledger.register_root(extended, issuer_id="host")
    local.join("analyst", capabilities={"analyze"}, grant_id=extended.grant_id)
    profile = engine.broker.subscriptions.get(scope, "analyst")
    engine.broker.subscriptions.update(
        scope, agent_id="analyst", issuer_id="host", expected_version=profile.version,
        description=profile.description, needs=profile.needs, data_labels=frozenset({"restricted_extra"}),
    )
    engine.allow_model_data, engine.model_recipient_id = True, "model-endpoint"
    engine.providers["analyst"].is_remote = True
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls and not outbox.records


def test_policy_worker_rechecks_profile_before_sending_model_input(tmp_path, monkeypatch):
    scope, _grants, engine, first, outbox = _setup(tmp_path)

    def changed_before_dispatch(callback, *args, **_kwargs):
        current = engine.broker.subscriptions.get(scope, "analyst")
        engine.broker.update_subscription(
            scope, agent_id="analyst", description="changed before worker dispatch",
            needs=current.needs, expected_version=current.version,
        )
        return callback(*args)

    monkeypatch.setattr("clawkeeper_core.coordination.engine.bounded_policy_call", changed_before_dispatch)
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls and not outbox.records


def test_generation_change_requires_reset_and_clears_old_context(tmp_path):
    scope, _grants, engine, first, _outbox = _setup(tmp_path)
    engine.enqueue(first)
    engine.step()  # One actual calculation; its continuation is still queued.
    assert engine._contexts[(scope, "analyst")].history
    engine.broker.broker._generation[scope.task_id] = 1
    assert engine.step().status == "paused"
    engine.reset_context(scope, 1, ("source",))
    assert not engine._contexts and not engine._queue
    assert engine.tool_calls == 1
    with pytest.raises(AuthorizationError):
        engine.enqueue(first)


def test_changed_profile_during_reaction_rejects_stale_rewrite(tmp_path):
    scope, _grants, engine, first, outbox = _setup(tmp_path)
    original = engine.providers["analyst"]

    def react(context):
        current = engine.broker.subscriptions.get(scope, "analyst")
        engine.broker.update_subscription(
            scope, agent_id="analyst", description="new trusted profile",
            needs=current.needs, expected_version=current.version,
        )
        return SubscriptionRewrite(context.profile_description)

    engine.providers["analyst"] = ScriptedRAPSProvider(publish=original.publish, react=react)
    assert engine.run([first]).status == "paused"
    assert engine.broker.subscriptions.get(scope, "analyst").description == "new trusted profile"
    assert not outbox.records
