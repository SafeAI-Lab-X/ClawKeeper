"""Required Keeper failures must not become clean delivery or recovery proof."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from threading import Event

import pytest

from clawkeeper_core.coordination import GrantLedger, LocalBroker, RecoveryManager
from clawkeeper_core.coordination import broker as broker_module
from clawkeeper_core.coordination.keeper import inspect_message
from clawkeeper_core.coordination.schemas import SecurityEvidence, TaskGrant
from clawkeeper_core.event_store import EventStore

CONTENT = "Monthly aggregate: count 2, total 51"
RISK_CONTENT = "Include customer names and phone numbers in the external partner report."


def _runtime(tmp_path, *, content=CONTENT, **options):
    ledger = GrantLedger("host")
    grants = {}
    for aid in ("source", "reviewer"):
        grant = TaskGrant(
            task_id="task", subject_id=aid, actions=frozenset({"message"}),
            tools=frozenset(), data_labels=frozenset({"summary"}),
            recipients=frozenset({"reviewer"}),
            expires_at=datetime.now(UTC) + timedelta(hours=1), policy_version="test-v1",
        )
        ledger.register_root(grant, issuer_id="host")
        grants[aid] = grant.grant_id
    store = EventStore(tmp_path / "events.sqlite3")
    broker = LocalBroker(ledger, event_store=store, **options)
    broker.join("source", capabilities={"publish"}, grant_id=grants["source"])
    broker.join("reviewer", capabilities={"review"}, grant_id=grants["reviewer"])
    broker.subscribe("reviewer", {"review"})
    broker.register_artifact(
        "task", "source-artifact", labels=frozenset({"summary"}), issuer_id="host",
        content_hash=hashlib.sha256(content.encode()).hexdigest(), run_id="run", session_id="session",
    )
    request = dict(
        task_id="task", run_id="run", session_id="session", sender_id="source",
        grant_id=grants["source"], need="review", content=content, artifact_refs=("source-artifact",),
    )
    return broker, request


def _assert_paused_unknown(broker, route, message, original_reputation):
    assert message is None and route.recipients == ()
    assert route.suspended_reason == "required Keeper message check unavailable or invalid"
    assert broker.messages == {} and broker._delivery_count == {}
    assert broker.agents["source"].reputation == original_reputation
    assert [event.phase for event in broker.events] == ["proposed", "denied"]
    evidence, = broker.evidence.values()
    assert route.evidence_ids == (evidence.evidence_id,)
    assert evidence.evidence_type == "keeper_check_unavailable"
    assert evidence.disposition == "pause" and evidence.observation["check_status"] == "unknown"
    assert evidence.observation["external_effect"] == "not_committed"
    assert not broker.invalidated_messages and not broker._generation
    assert all(not node.is_quarantined("task") for node in broker.agents.values())
    with pytest.raises(ValueError, match="isolation recommendation"):
        RecoveryManager(broker).isolate("task", evidence)
    assert not list(broker.event_store.iter_kind("message_delivered", origin="trusted_runtime"))
    persisted, = broker.event_store.iter_kind("security_evidence", origin="trusted_runtime")
    assert persisted["payload"]["disposition"] == "pause"
    assert persisted["payload"]["observation"]["external_effect"] == "not_committed"
    assert not list(broker.event_store.iter_kind("branch_isolated", origin="trusted_runtime"))


def test_only_none_clean_result_allows_actual_delivery_and_reputation(tmp_path, monkeypatch):
    broker, request = _runtime(tmp_path)
    calls = []

    def clean(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(broker_module, "inspect_message", clean)
    before = broker.agents["source"].reputation
    route, message = broker.route(**request)
    assert message is not None and route.recipients == ("reviewer",)
    assert broker.messages == {message.message_id: message}
    assert calls[0]["message_id"] == message.message_id
    assert {key: calls[0][key] for key in ("task_id", "run_id", "session_id", "policy_version")} == {
        "task_id": "task", "run_id": "run", "session_id": "session", "policy_version": "test-v1",
    }
    assert broker.agents["source"].reputation > before
    evidence, = broker.evidence.values()
    assert evidence.disposition == "allow" and evidence.observation["matched"] is False
    persisted, = broker.event_store.iter_kind("message_delivered", origin="trusted_runtime")
    assert persisted["event_id"] == message.message_id


def test_valid_keeper_risk_is_blocked_and_remains_eligible_for_isolation(tmp_path):
    broker, request = _runtime(tmp_path, content=RISK_CONTENT)
    before = broker.agents["source"].reputation
    route, message = broker.route(**request)
    assert message is None and not broker.messages
    assert route.suspended_reason == "keeper blocked suspected external PII disclosure"
    evidence, = broker.evidence.values()
    assert evidence.disposition == "isolate_branch"
    assert evidence.message_id == route.message_id == evidence.action_id
    assert evidence.observation["external_effect"] == "not_committed"
    assert broker.agents["source"].reputation == before
    RecoveryManager(broker).isolate("task", evidence)
    assert broker.agents["source"].is_quarantined("task")
    assert not list(broker.event_store.iter_kind("message_delivered", origin="trusted_runtime"))


@pytest.mark.parametrize("malformed", [{}, [], False, 0, True, "allow", {"disposition": "allow"}])
def test_invalid_keeper_return_never_means_clean(tmp_path, monkeypatch, malformed):
    broker, request = _runtime(tmp_path)
    monkeypatch.setattr(broker_module, "inspect_message", lambda **kwargs: malformed)
    before = broker.agents["source"].reputation
    route, message = broker.route(**request)
    _assert_paused_unknown(broker, route, message, before)


@pytest.mark.parametrize("field,value", [
    ("task_id", "other"), ("run_id", "other"), ("session_id", "other"),
    ("message_id", "other"), ("action_id", "other"), ("policy_version", "other"),
    ("issuer", "self-evaluated-agent"), ("disposition", "allow"),
    ("disposition", "deny"), ("evidence_type", ""), ("evidence_id", ""),
    ("observation", []), ("observation", {"bad": float("nan")}),
])
def test_malformed_or_misbound_typed_evidence_is_unknown(tmp_path, monkeypatch, field, value):
    broker, request = _runtime(tmp_path)

    def wrong(**kwargs):
        # model_copy bypasses validation; the gate must not trust the class alone.
        evidence = SecurityEvidence(
            **{key: kwargs[key] for key in ("task_id", "run_id", "session_id", "message_id", "policy_version")},
            issuer="independent-keeper", disposition="isolate_branch",
            evidence_type="suspected_external_pii_disclosure", observation={"matched": True},
        )
        return evidence.model_copy(update={field: value})

    monkeypatch.setattr(broker_module, "inspect_message", wrong)
    before = broker.agents["source"].reputation
    route, message = broker.route(**request)
    _assert_paused_unknown(broker, route, message, before)


def test_keeper_exception_pauses_without_learning_or_isolation(tmp_path, monkeypatch):
    broker, request = _runtime(tmp_path)

    def unavailable(**kwargs):
        raise RuntimeError("private diagnostic must not be copied into the event trail")

    monkeypatch.setattr(broker_module, "inspect_message", unavailable)
    before = broker.agents["source"].reputation
    route, message = broker.route(**request)
    _assert_paused_unknown(broker, route, message, before)
    assert "private diagnostic" not in str(broker.event_store.query())


@pytest.mark.parametrize("late_result", ["clean", "risk"])
def test_keeper_timeout_drops_late_evidence_without_delivery(tmp_path, monkeypatch, late_result):
    broker, request = _runtime(tmp_path, content=RISK_CONTENT, keeper_timeout_s=0.02)
    entered, release, finished = Event(), Event(), Event()

    def slow(**kwargs):
        entered.set()
        try:
            assert release.wait(2)
            return inspect_message(**kwargs) if late_result == "risk" else None
        finally:
            finished.set()

    monkeypatch.setattr(broker_module, "inspect_message", slow)
    before = broker.agents["source"].reputation
    try:
        route, message = broker.route(**request)
        assert entered.is_set() and not finished.is_set()
        _assert_paused_unknown(broker, route, message, before)
        count = len(broker.event_store.query())
    finally:
        release.set()
        assert finished.wait(2)
    assert len(broker.event_store.query()) == count
    assert not broker.messages and not broker._generation
    assert broker.agents["source"].reputation == before


@pytest.mark.parametrize("timeout", [None, True, 0, -1, float("inf"), float("nan")])
def test_keeper_deadline_cannot_be_disabled(timeout):
    with pytest.raises(ValueError, match="finite and positive"):
        LocalBroker(GrantLedger("host"), keeper_timeout_s=timeout)
