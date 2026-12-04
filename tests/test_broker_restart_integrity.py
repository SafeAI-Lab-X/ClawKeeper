"""Real SQLite restart checks without invoking optional shell parsers."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from clawkeeper_core.coordination import GrantLedger, LocalBroker, TrustedToolRunner
from clawkeeper_core.coordination.runtime import ToolExecutionBlocked
from clawkeeper_core.coordination.schemas import TaskGrant
from clawkeeper_core.event_store import EventStore

CONTENT = "Monthly sales summary: 120"
INDEPENDENT_SESSION_DELIVERIES = 2


def _fixture(tmp_path, **limits):
    ledger = GrantLedger("trusted-ingress")
    grants = {}
    for agent in ("sender", "reviewer"):
        grant = TaskGrant(
            task_id="task", subject_id=agent, actions=frozenset({"message", "tool"}),
            tools=frozenset({"read"}), recipients=frozenset({"reviewer"}),
            data_labels=frozenset({"aggregate_summary"}),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        ledger.register_root(grant, issuer_id="trusted-ingress")
        grants[agent] = grant.grant_id
    path = tmp_path / "events.sqlite3"
    broker = LocalBroker(ledger, event_store=EventStore(path), **limits)
    _join(broker, grants)
    broker.register_artifact(
        "task", "trusted-summary", labels=frozenset({"aggregate_summary"}),
        issuer_id="trusted-ingress", content_hash=hashlib.sha256(CONTENT.encode()).hexdigest(),
    )
    return broker, grants, path


def _join(broker, grants):
    broker.join("sender", capabilities={"publish"}, grant_id=grants["sender"])
    broker.join("reviewer", capabilities={"review"}, grant_id=grants["reviewer"])
    broker.subscribe("reviewer", {"review"})


def _route(broker, grants, **changes):
    request = dict(
        task_id="task", run_id="run", session_id="session", sender_id="sender",
        grant_id=grants["sender"], need="review", content=CONTENT,
        artifact_refs=("trusted-summary",),
    )
    request.update(changes)
    return broker.route(**request)


def _restart(broker, grants, path, **limits):
    restored = LocalBroker(broker.ledger, event_store=EventStore(path), **limits)
    _join(restored, grants)
    return restored


def _deliveries(path):
    return list(EventStore(path).iter_kind("message_delivered", origin="trusted_runtime"))


def test_committed_delivery_budget_survives_restart_and_repeated_attachment(tmp_path):
    broker, grants, path = _fixture(tmp_path, max_deliveries=1)
    assert _route(broker, grants)[1] is not None
    restored = _restart(broker, grants, path, max_deliveries=1)
    restored.event_store = EventStore(path)
    restored.event_store = EventStore(path)
    route, message = _route(restored, grants)
    assert message is None and route.suspended_reason == "delivery budget exhausted"
    assert restored._delivery_count == {"task": 1}
    assert len(_deliveries(path)) == 1


def test_denied_attempt_budget_survives_restart_without_log_growth(tmp_path):
    broker, grants, path = _fixture(tmp_path, max_route_attempts=2)
    broker.subscribe("reviewer", set())
    for _ in range(2):
        assert _route(broker, grants)[1] is None
    exhausted, _ = _route(broker, grants)
    assert exhausted.suspended_reason == "route attempt budget exhausted"
    original_count = len(EventStore(path).query())
    restored = _restart(broker, grants, path, max_route_attempts=2)
    for _ in range(3):
        route, message = _route(restored, grants)
        assert message is None and route.suspended_reason == "route attempt budget exhausted"
    assert restored._route_attempt_count == {"task": 2}
    assert len(EventStore(path).query()) == original_count
    assert not _deliveries(path)


def test_committed_attempt_without_final_route_consumes_budget_after_restart(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    broker.event_store.append({
        "event_id": "reserved-before-crash", "kind": "route_attempt", "agent_id": "sender",
        "task_id": "task", "run_id": "run", "session_id": "session",
        "payload": {"grant_id": grants["sender"], "generation": 0},
    }, origin="trusted_runtime")
    restored = _restart(broker, grants, path, max_route_attempts=1)
    route, message = _route(restored, grants)
    assert message is None and route.suspended_reason == "route attempt budget exhausted"
    assert not _deliveries(path)


def test_restart_keeps_message_idempotency_without_restoring_sensitive_body(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    _, original = _route(broker, grants, idempotency_key="same")
    restored = _restart(broker, grants, path)
    route, message = _route(restored, grants, idempotency_key="same")
    assert message is None and route.duplicate
    assert route.suspended_reason == "duplicate delivery suppressed"
    assert restored.messages[original.message_id].idempotency_key == "same"
    assert not restored.messages[original.message_id].content_available
    assert restored.messages[original.message_id].content == ""
    with pytest.raises(ValueError, match="different content"):
        _route(restored, grants, idempotency_key="same", content="modified report")
    assert len(_deliveries(path)) == 1
    assert CONTENT not in str(EventStore(path).query())
    after_conflict = _restart(restored, grants, path)
    assert after_conflict._route_attempt_count == {"task": 3}


@pytest.mark.parametrize("change", ["sender_revoke", "recipient_revoke", "quarantine", "generation"])
def test_restored_duplicate_obeys_latest_authorization_and_generation(tmp_path, change):
    broker, grants, path = _fixture(tmp_path)
    _route(broker, grants, idempotency_key="same")
    restored = _restart(broker, grants, path)
    if change.endswith("revoke"):
        agent = "sender" if change == "sender_revoke" else "reviewer"
        restored.ledger.revoke(grants[agent], issuer_id="trusted-ingress")
        expected = "revoked"
    elif change == "quarantine":
        restored.agents["reviewer"].quarantined_tasks.add("task")
        expected = "isolated"
    else:
        restored._generation["task"] = 1
        expected = "stale generation"
    route, message = _route(restored, grants, idempotency_key="same")
    assert message is None and route.duplicate and expected in route.suspended_reason
    assert not route.recipients
    assert len(_deliveries(path)) == 1


def test_same_key_in_another_session_does_not_suppress_independent_delivery(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    _route(broker, grants, idempotency_key="same")
    restored = _restart(broker, grants, path)
    route, message = _route(restored, grants, idempotency_key="same", session_id="other-session")
    assert message is not None and not route.duplicate
    assert len(_deliveries(path)) == INDEPENDENT_SESSION_DELIVERIES


def test_legacy_trusted_receipts_preserve_budget_and_pause_unknown_fingerprint(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    _route(broker, grants, idempotency_key="same")
    legacy_path = tmp_path / "legacy.sqlite3"
    legacy = EventStore(legacy_path)
    for event in EventStore(path).query():
        if event["kind"] == "route_attempt":
            continue
        event["payload"].pop("request_fingerprint", None)
        event["payload"].pop("tool_call_id", None)
        event["payload"].get("details", {}).pop("route_attempt_id", None)
        legacy.append(event, origin="trusted_runtime")
    restored = _restart(broker, grants, legacy_path)
    assert restored._route_attempt_count == {"task": 1}
    assert restored._delivery_count == {"task": 1}
    route, message = _route(restored, grants, idempotency_key="same")
    assert message is None and "lacks a request fingerprint" in route.suspended_reason
    assert len(_deliveries(legacy_path)) == 1
    # Mixed old/new evidence and repeated restoration must not double count.
    restored = _restart(restored, grants, legacy_path)
    restored.event_store = EventStore(legacy_path)
    assert restored._route_attempt_count == {"task": 2}


def test_unverified_claims_cannot_consume_budgets_or_create_idempotent_deliveries(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    for kind in ("route_attempt", "proposed", "message_delivered"):
        broker.event_store.append({
            "event_id": kind, "kind": kind, "agent_id": "sender",
            "task_id": "task", "run_id": "run", "session_id": "session",
            "payload": {"result_ref": "forged", "idempotency_key": "same"},
        })
    restored = _restart(broker, grants, path, max_deliveries=1, max_route_attempts=1)
    assert _route(restored, grants, idempotency_key="same")[1] is not None
    assert restored._route_attempt_count == {"task": 1}
    assert len(_deliveries(path)) == 1


def test_missing_accepted_route_prevents_unsafe_duplicate_recovery(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    _route(broker, grants, idempotency_key="same")
    incomplete = EventStore(tmp_path / "incomplete.sqlite3")
    for event in EventStore(path).query():
        if event["kind"] != "route_decision":
            incomplete.append(event, origin="trusted_runtime")
    with pytest.raises(ValueError, match="no accepted route decision"):
        LocalBroker(broker.ledger, event_store=incomplete)


def test_budget_reservation_storage_failure_prevents_actual_delivery(tmp_path):
    broker, grants, path = _fixture(tmp_path)

    class BrokenBudgetStore(EventStore):
        def append(self, event, *, origin="unverified"):
            if event["kind"] == "route_attempt":
                raise OSError("budget journal unavailable")
            return super().append(event, origin=origin)

    broker.event_store = BrokenBudgetStore(path)
    with pytest.raises(OSError, match="budget journal unavailable"):
        _route(broker, grants)
    assert not broker.messages and not broker._route_attempt_count
    assert not _deliveries(path)


def test_failed_store_attachment_rolls_back_budgets_and_duplicate_cache(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    _route(broker, grants, idempotency_key="same")
    state_names = (
        "_route_attempt_ids", "_route_attempt_count", "_delivery_count",
        "_delivery_fingerprints", "_idempotent_deliveries", "_route_budget_decisions",
    )
    before = {name: getattr(broker, name) for name in state_names}
    old_store = broker.event_store
    broken = EventStore(tmp_path / "broken.sqlite3")
    broken.append({
        "event_id": "extra-attempt", "kind": "route_attempt", "agent_id": "sender",
        "task_id": "task", "run_id": "run", "payload": {},
    }, origin="trusted_runtime")
    broken.append({
        "event_id": "invalid-route", "kind": "route_decision", "agent_id": "sender",
        "task_id": "task", "run_id": "run", "payload": {},
    }, origin="trusted_runtime")
    with pytest.raises(ValueError):
        broker.event_store = broken
    assert broker.event_store is old_store
    assert all(getattr(broker, name) is value for name, value in before.items())
    assert broker._route_attempt_count == {"task": 1}
    assert _route(broker, grants, idempotency_key="same")[1] is None
    assert len(_deliveries(path)) == 1


def test_denied_tool_call_identity_persists_and_is_not_a_route_attempt(tmp_path):
    broker, grants, path = _fixture(tmp_path)
    runner = TrustedToolRunner(broker)
    with pytest.raises(ToolExecutionBlocked, match="tool is outside the grant"):
        runner.execute(
            task_id="task", run_id="run", session_id="session", agent_id="sender",
            grant_id=grants["sender"], tool_name="unauthorized", args={}, tool_call_id="call-1",
        )
    events = [event for event in EventStore(path).query() if event["kind"] in {"proposed", "denied"}]
    assert [event["kind"] for event in events] == ["proposed", "denied"]
    assert all(event["payload"]["tool_call_id"] == "call-1" for event in events)
    restored = _restart(broker, grants, path, max_route_attempts=1)
    assert restored._route_attempt_count == {}
    assert _route(restored, grants)[1] is not None
