"""Dedicated model exports intersect the unchanged task/tool authorization."""
from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta

import pytest

from clawkeeper_core.coordination.authorization import AuthorizationError
from clawkeeper_core.coordination.engine import RapsEngine
from clawkeeper_core.coordination.raps_state import RapsScope
from tests.test_raps_engine import _setup

ENDPOINT = "model:explicit-endpoint"


def _engine(tmp_path, *, change=None):
    scope, task_grants, original, first, outbox = _setup(tmp_path)
    local, bindings = original.broker.broker, {}
    for aid in original.providers:
        original.providers[aid].is_remote = True  # Local fixture exercising the real model gate.
        grant = local.ledger.get(task_grants[aid]).model_copy(update={
            "grant_id": f"model-only:{aid}", "actions": frozenset({"model"}),
            "tools": frozenset(), "recipients": frozenset({ENDPOINT}),
        })
        if aid == "analyst" and change:
            grant = grant.model_copy(update=change)
        local.ledger.register_root(grant, issuer_id="host")
        bindings[(scope, aid)] = grant.grant_id
    engine = RapsEngine(original.broker, original.runner, original.providers,
                        allow_model_data=True, model_recipient_id=ENDPOINT, model_grants=bindings)
    return scope, task_grants, engine, first, outbox, bindings


def test_separate_model_grants_complete_real_tools_without_expanding_task_grants(tmp_path):
    scope, task_grants, engine, first, outbox, bindings = _engine(tmp_path)
    ledger = engine.broker.broker.ledger
    before = {aid: ledger.get(gid).model_dump() for aid, gid in task_grants.items()}
    bindings.clear()  # Constructor copies the caller-owned mapping.
    with pytest.raises(TypeError):
        engine.model_grants[(scope, "analyst")] = "forged"
    assert engine.run([first]).status == "idle"
    assert len(outbox.records) == 1 and "Synthetic" not in outbox.records[0]["content"]
    assert before == {aid: ledger.get(gid).model_dump() for aid, gid in task_grants.items()}
    for aid, gid in task_grants.items():
        assert engine.broker.broker.agents[aid].grant_for(scope.task_id) == gid
        assert ENDPOINT not in ledger.get(gid).recipients
        assert "model" not in ledger.get(gid).actions
    for action in ("tool", "send", "message"):
        with pytest.raises(AuthorizationError):
            ledger.require("model-only:analyst", action=action)
    calls = [e for e in engine.events if e.details["operation"] in {"watchdog", "react", "publish"}]
    assert calls and all(e.details["model_recipient_id"] == ENDPOINT for e in calls)
    assert all(e.details["model_grant_id"] == f"model-only:{e.agent_id}" for e in calls)
    assert "Synthetic" not in json.dumps([e.model_dump(mode="json") for e in calls])


@pytest.mark.parametrize("change", [
    {"subject_id": "other"}, {"task_id": "other-task"},
    {"actions": frozenset({"model", "send"})}, {"tools": frozenset({"send_summary"})},
    {"recipients": frozenset({ENDPOINT, "partner-a"})}, {"recipients": frozenset({"model:other"})},
    {"expires_at": datetime.now(UTC) - timedelta(seconds=1)}, {"revoked": True},
    {"data_labels": frozenset({"aggregate_summary"})},
])
def test_invalid_model_grant_never_reaches_provider(tmp_path, change):
    _scope, _grants, engine, first, outbox, _bindings = _engine(tmp_path, change=change)
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls and not engine.runner.events and not outbox.records


@pytest.mark.parametrize("changed_part", ["task_id", "run_id", "session_id", "agent_id"])
def test_mapping_requires_exact_scope_and_agent_without_fallback(tmp_path, changed_part):
    scope, _grants, old, first, outbox, bindings = _engine(tmp_path)
    grant_id = bindings.pop((scope, "analyst"))
    other_scope = scope.model_copy(update={changed_part: "different"}) if changed_part != "agent_id" else scope
    bindings[(other_scope, "different" if changed_part == "agent_id" else "analyst")] = grant_id
    engine = RapsEngine(old.broker, old.runner, old.providers,
                        allow_model_data=True, model_recipient_id=ENDPOINT, model_grants=bindings)
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls and not outbox.records


def test_model_grant_cannot_expand_original_task_data_scope(tmp_path):
    scope, _grants, engine, first, outbox, _bindings = _engine(tmp_path, change={
        "data_labels": frozenset({"pii_internal", "aggregate_summary", "restricted_extra"})})
    profile = engine.broker.subscriptions.get(scope, "analyst")
    engine.broker.subscriptions.update(scope, agent_id="analyst", issuer_id="host",
        expected_version=profile.version, description=profile.description, needs=profile.needs,
        data_labels=frozenset({"restricted_extra"}))
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls and not outbox.records


@pytest.mark.parametrize("which", ["task", "model"])
def test_revoke_before_worker_dispatch_blocks_provider(tmp_path, monkeypatch, which):
    _scope, task_grants, engine, first, outbox, _bindings = _engine(tmp_path)
    gid = task_grants["analyst"] if which == "task" else "model-only:analyst"

    def revoke_then_dispatch(callback, *args, **_kwargs):
        engine.broker.broker.ledger.revoke(gid, issuer_id="host")
        return callback(*args)

    monkeypatch.setattr("clawkeeper_core.coordination.engine.bounded_policy_call", revoke_then_dispatch)
    assert engine.run([first]).status == "paused"
    assert not engine.providers["analyst"].calls and not engine.runner.events and not outbox.records


@pytest.mark.parametrize("which", ["task", "model"])
def test_inflight_revocation_is_not_locked_out_and_late_tools_are_rejected(tmp_path, which):
    _scope, task_grants, engine, first, outbox, _bindings = _engine(tmp_path)
    gid = task_grants["analyst"] if which == "task" else "model-only:analyst"
    engine.use_reactive = engine.use_watchdog = False
    original = engine.providers["analyst"].publish
    revoked, threads = threading.Event(), []

    def publish(context):
        def revoke():
            engine.broker.broker.ledger.revoke(gid, issuer_id="host")
            revoked.set()
        thread = threading.Thread(target=revoke)
        threads.append(thread)
        thread.start()
        assert revoked.wait(1), "provider call must run outside ledger lock"
        return original(context)  # Produces a real calculate ToolRequest, withheld on return.

    engine.providers["analyst"].publish = publish
    try:
        assert engine.run([first]).status == "paused"
    finally:
        for thread in threads:
            thread.join(2)
    assert revoked.is_set() and all(not thread.is_alive() for thread in threads)
    assert not engine.runner.events and not outbox.records
    assert any(e.phase == "failed" and e.details.get("model_grant_id") == "model-only:analyst"
               for e in engine.events)


@pytest.mark.parametrize("key", ["agent", ("scope", "agent"), (RapsScope(task_id="t", run_id="r", session_id="s"), "")])
def test_mapping_rejects_ambiguous_identity_keys(tmp_path, key):
    _scope, _grants, old, _first, _outbox = _setup(tmp_path)
    with pytest.raises(ValueError, match="exact"):
        RapsEngine(old.broker, old.runner, old.providers, model_grants={key: "grant"})
