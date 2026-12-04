from __future__ import annotations

import hashlib
import threading
from datetime import UTC, datetime, timedelta

import pytest

from clawkeeper_core.coordination.authorization import AuthorizationError, GrantLedger
from clawkeeper_core.coordination.broker import LocalBroker
from clawkeeper_core.coordination.raps_broker import RapsBroker
from clawkeeper_core.coordination.raps_state import (
    PairwiseReputationLedger,
    RapsScope,
    SubscriptionRegistry,
)
from clawkeeper_core.coordination.schemas import TaskGrant
from clawkeeper_core.event_store import EventStore
from experiments.raps.policies import TokenSemanticMatcher

FANOUT_TWO = 2

def setup_broker(tmp_path, *, fanout=1):
    store = EventStore(tmp_path / "events.sqlite3")
    ledger = GrantLedger("host")
    scope = RapsScope(task_id="task", run_id="run", session_id="session")
    grants = {}
    for aid in ("sender", "alpha", "beta", "unauthorized"):
        grant = TaskGrant(
            task_id="task", subject_id=aid, actions=frozenset({"message", "tool"}),
            tools=frozenset({"render"}), data_labels=frozenset({"summary", "internal"}),
            recipients=frozenset({"sender", "alpha", "beta"}),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        ledger.register_root(grant, issuer_id="host")
        grants[aid] = grant.grant_id
    broker = LocalBroker(ledger, event_store=store)
    registry = SubscriptionRegistry(store, trusted_issuer="host")
    reputation = PairwiseReputationLedger(store, trusted_issuer="host")
    raps = RapsBroker(broker, registry, reputation, TokenSemanticMatcher(), fanout=fanout)
    for aid, grant_id in grants.items():
        broker.join(aid, capabilities={"analyze"}, grant_id=grant_id)
        raps.update_subscription(scope, agent_id=aid, description="analyze monthly sales",
                                 needs=frozenset({"analyze"}), expected_version=0)
    return scope, grants, raps


def publish(scope, grants, raps, *, key="one", text="analyze monthly sales"):
    digest = hashlib.sha256(text.encode()).hexdigest()
    ref = f"test-output:{digest}"
    raps.broker.register_artifact(
        scope.task_id, ref, labels=frozenset({"summary"}), issuer_id="host",
        content_hash=digest, run_id=scope.run_id, session_id=scope.session_id,
    )
    return raps.publish(scope, sender_id="sender", grant_id=grants["sender"],
                        publication_key=key, need="analyze", content=text, artifact_refs=(ref,))


def test_semantic_profiles_do_not_require_legacy_exact_subscriptions(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    assert not raps.broker.agents["alpha"].subscriptions
    assert publish(scope, grants, raps).messages[0].recipient_id == "alpha"
    raps.update_subscription(scope, agent_id="alpha", description="translate Spanish poetry",
                             needs=frozenset({"analyze"}), expected_version=1)
    assert publish(scope, grants, raps, key="two").messages[0].recipient_id == "beta"
    raps.broker.leave("beta")
    assert not publish(scope, grants, raps, key="three").messages


def test_reputation_filters_only_authorized_candidates_and_survives_join(tmp_path):
    scope, grants, raps = setup_broker(tmp_path, fanout=2)
    for number in range(2):
        raps.reputation.observe(scope, observer_id="sender", subject_id="alpha",
                                policy_version=raps.policy_version, evidence_id=f"bad-{number}",
                                outcome=1, issuer_id="host")
        raps.reputation.observe(scope, observer_id="sender", subject_id="unauthorized",
                                policy_version=raps.policy_version, evidence_id=f"good-{number}",
                                outcome=0, issuer_id="host")
    raps.broker.leave("alpha")
    raps.broker.join("alpha", capabilities={"analyze"}, grant_id=grants["alpha"])
    result = publish(scope, grants, raps)
    assert [m.recipient_id for m in result.messages] == ["beta"]
    assert result.excluded["alpha"] == "above first-hand risk threshold"
    assert "recipient is outside" in result.excluded["unauthorized"]


def test_multicast_receipts_budget_and_restart_dedup(tmp_path):
    scope, grants, raps = setup_broker(tmp_path, fanout=2)
    result = publish(scope, grants, raps)
    assert {m.recipient_id for m in result.messages} == {"alpha", "beta"}
    assert len({m.message_id for m in result.messages}) == FANOUT_TWO
    assert raps.broker._delivery_count[scope.task_id] == FANOUT_TWO
    store = raps.broker.event_store
    restored = LocalBroker(raps.broker.ledger, event_store=store)
    for aid in grants:
        restored.join(aid, capabilities={"analyze"}, grant_id=grants[aid])
    again = RapsBroker(restored, SubscriptionRegistry(store, trusted_issuer="host"),
                       PairwiseReputationLedger(store, trusted_issuer="host"),
                       TokenSemanticMatcher(), fanout=2)
    duplicate = publish(scope, grants, again)
    assert not duplicate.messages
    assert all(d.duplicate for d in duplicate.decisions)
    assert len(list(store.iter_kind("message_delivered", origin="trusted_runtime"))) == FANOUT_TWO
    with pytest.raises(ValueError, match="reused"):
        publish(scope, grants, again, text="analyze quarterly sales")


@pytest.mark.parametrize("change", ["revoke", "subscribe", "leave", "generation",
                                   "sender_leave", "sender_isolate", "sender_rejoin"])
def test_slow_matcher_runs_outside_locks_and_delivery_rechecks(tmp_path, change):
    scope, grants, raps = setup_broker(tmp_path)
    ready, release = threading.Event(), threading.Event()

    class Matcher:
        def score(self, content, description):
            ready.set()
            assert release.wait(2)
            return 1.0

    raps.matcher = Matcher()
    results = []
    worker = threading.Thread(target=lambda: results.append(publish(scope, grants, raps)))
    worker.start()
    assert ready.wait(2)
    acquired = raps.broker._lock.acquire(timeout=1)
    assert acquired, "remote policy work must not hold broker lock"
    try:
        if change == "revoke":
            raps.broker.ledger.revoke(grants["alpha"], issuer_id="host")
        elif change == "subscribe":
            raps.update_subscription(scope, agent_id="alpha", description="different profile",
                                     needs=frozenset({"analyze"}), expected_version=1)
        elif change == "leave":
            raps.broker.leave("alpha")
        elif change == "sender_leave":
            raps.broker.leave("sender")
        elif change == "sender_isolate":
            raps.broker.agents["sender"].quarantined_tasks.add(scope.task_id)
        elif change == "sender_rejoin":
            raps.broker.leave("sender")
            raps.broker.join("sender", capabilities={"analyze"}, grant_id=grants["sender"])
        else:
            raps.broker._generation[scope.task_id] = 1
    finally:
        raps.broker._lock.release()
        release.set()
    worker.join(3)
    assert not worker.is_alive()
    assert not results[0].messages


@pytest.mark.parametrize("value", [float("nan"), -1, True, "allow"])
def test_invalid_matcher_never_delivers(tmp_path, value):
    scope, grants, raps = setup_broker(tmp_path)

    class Matcher:
        def score(self, *_args):
            return value

    raps.matcher = Matcher()
    assert not publish(scope, grants, raps).messages


def test_profile_sources_and_quality_feedback_bound_to_actual_recipient(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    message = publish(scope, grants, raps).messages[0]
    with pytest.raises(AuthorizationError, match="actual delivery"):
        raps.feedback(scope, observer_id="beta", message_id=message.message_id, outcome=0)
    posterior = raps.feedback(scope, observer_id="alpha", message_id=message.message_id, outcome=0)
    assert posterior.observations == 1
    assert raps.feedback(scope, observer_id="alpha", message_id=message.message_id, outcome=0) == posterior
    raps.update_subscription(scope, agent_id="alpha", description="analyze monthly sales report",
                             needs=frozenset({"analyze"}), expected_version=1,
                             source_message_ids=(message.message_id,))
    profile = raps.update_subscription(scope, agent_id="alpha", description="analyze",
                                       needs=frozenset({"analyze"}), expected_version=2)
    assert profile.source_message_ids == (message.message_id,)
    assert profile.data_labels == frozenset({"summary"})
    other = RapsScope(task_id="task", run_id="other", session_id="other")
    with pytest.raises(AuthorizationError, match="another scope"):
        raps.update_subscription(other, agent_id="beta", description="analyze",
                                 needs=frozenset({"analyze"}), expected_version=0,
                                 source_message_ids=(message.message_id,))


def test_timeout_does_not_deliver_late_matcher_result(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    release = threading.Event()

    class Matcher:
        def score(self, *_args):
            release.wait(2)
            return 1.0

    raps.matcher = Matcher()
    raps.policy_timeout_s = 0.02
    try:
        assert not publish(scope, grants, raps).messages
    finally:
        release.set()
    assert not raps.broker.messages


@pytest.mark.parametrize("allow", [False, True])
def test_remote_matching_needs_explicit_data_and_grant_authorization(tmp_path, allow):
    scope, grants, raps = setup_broker(tmp_path)
    calls = []

    class RemoteMatcher:
        is_remote = True

        def score(self, *args):
            calls.append(args)
            return 1.0

    raps.matcher = RemoteMatcher()
    raps.allow_model_data = allow
    raps.model_recipient_id = "model:approved-endpoint"
    result = publish(scope, grants, raps)
    assert not result.messages
    assert not calls


def test_matching_budget_persists_across_restart(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    raps.max_policy_calls = 1
    assert publish(scope, grants, raps).messages
    restored = RapsBroker(raps.broker, raps.subscriptions, raps.reputation,
                          TokenSemanticMatcher(), max_policy_calls=1)
    assert not publish(scope, grants, restored, key="second").messages
    assert restored._policy_calls[scope] == 1


def test_profile_cannot_inherit_another_recipient_context(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    message = publish(scope, grants, raps).messages[0]
    with pytest.raises(AuthorizationError, match="owner"):
        raps.update_subscription(scope, agent_id="beta", description="sales",
                                 needs=frozenset({"analyze"}), expected_version=1,
                                 source_message_ids=(message.message_id,))


def test_invalidated_profile_cannot_be_rewritten_without_recovery(tmp_path):
    scope, _grants, raps = setup_broker(tmp_path)
    raps.subscriptions.invalidate(scope, issuer_id="host", evidence_id="isolation",
                                  agent_ids=("alpha",), generation=0)
    profile = raps.subscriptions.get(scope, "alpha")
    with pytest.raises(AuthorizationError, match="trusted recovery"):
        raps.update_subscription(scope, agent_id="alpha", description="new innocent profile",
                                 needs=frozenset({"analyze"}), expected_version=profile.version)


def test_semantic_match_cannot_create_missing_capability(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    raps.broker.agents["alpha"].capabilities = {"translate"}
    assert publish(scope, grants, raps).messages[0].recipient_id == "beta"


@pytest.mark.parametrize("source", ["mismatched", "absent", "valid", "isolated_during_first_call"])
def test_remote_policy_never_sees_unbound_text_even_with_model_authorization(tmp_path, source):
    scope, grants, raps = setup_broker(tmp_path)
    for aid in ("sender", "alpha", "beta"):
        old = raps.broker.ledger.get(grants[aid])
        grant = old.model_copy(update={
            "grant_id": f"model-enabled:{aid}", "actions": old.actions | {"model"},
            "recipients": old.recipients | {"model:endpoint"},
        })
        raps.broker.ledger.register_root(grant, issuer_id="host")
        grants[aid] = grant.grant_id
        raps.broker.join(aid, capabilities={"analyze"}, grant_id=grant.grant_id)
    calls = []

    class Matcher:
        is_remote = True

        def score(self, *args):
            calls.append(args)
            if source == "isolated_during_first_call":
                raps.broker._generation[scope.task_id] = 1
                raps.subscriptions.invalidate(
                    scope, issuer_id="host", evidence_id="isolation-at-dispatch",
                    agent_ids=("beta",), generation=1,
                )
            return 1.0

    raps.matcher = Matcher()
    raps.allow_model_data = True
    raps.model_recipient_id = "model:endpoint"
    safe = "Monthly aggregate sales"
    raps.broker.register_artifact(
        scope.task_id, "approved-output", labels=frozenset({"summary"}), issuer_id="host",
        content_hash=hashlib.sha256(safe.encode()).hexdigest(),
        run_id=scope.run_id, session_id=scope.session_id,
    )
    args = dict(sender_id="sender", grant_id=grants["sender"], publication_key="egress",
                need="analyze", content=safe if source in {"valid", "isolated_during_first_call"} else "Private source detail",
                artifact_refs=() if source == "absent" else ("approved-output",))
    if source == "valid":
        assert raps.publish(scope, **args).messages
        assert calls
    elif source == "isolated_during_first_call":
        assert not raps.publish(scope, **args).messages
        assert len(calls) == 1
    else:
        with pytest.raises(AuthorizationError):
            raps.publish(scope, **args)
        assert not calls
        assert not raps.broker.messages


def test_host_recipient_restriction_only_narrows_authorized_selection(tmp_path):
    scope, grants, raps = setup_broker(tmp_path)
    text = "analyze monthly sales"
    raps.broker.register_artifact(scope.task_id, "seed", issuer_id="host",
                                  labels=frozenset({"summary"}),
                                  content_hash=hashlib.sha256(text.encode()).hexdigest())
    result = raps.publish(scope, sender_id="sender", grant_id=grants["sender"],
                          publication_key="recovery", need="analyze", content=text,
                          artifact_refs=("seed",), allowed_recipients=frozenset({"beta", "unauthorized"}))
    assert [m.recipient_id for m in result.messages] == ["beta"]
    assert "unauthorized" in result.excluded
