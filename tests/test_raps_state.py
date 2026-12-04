from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest
from pydantic import ValidationError

from clawkeeper_core.coordination.raps_state import (
    FEEDBACK_KIND,
    PROFILE_KIND,
    REVISION_KIND,
    PairwiseReputationLedger,
    RapsScope,
    SubscriptionRegistry,
)
from clawkeeper_core.event_store import EventIdConflictError, EventStore

ISSUER = "trusted-runner"
COLD_BADNESS = 0.5
BADNESS_THRESHOLD = 0.7


@pytest.fixture
def scope():
    return RapsScope(task_id="sales", run_id="run-1", session_id="session-1")


def update(registry, scope, **changes):
    args = {
        "agent_id": "analyst", "issuer_id": ISSUER, "expected_version": 0,
        "description": "Compute aggregate statistics", "needs": {"sales", "aggregate"},
        "source_message_ids": ("input-message",), "source_artifact_refs": ("input-artifact",),
        "data_labels": frozenset({"internal", "customer_data"}), "generation": 0,
    }
    args.update(changes)
    return registry.update(scope, **args)


def observe(ledger, scope, **changes):
    args = {
        "observer_id": "reviewer", "subject_id": "analyst", "policy_version": "quality-v1",
        "evidence_id": "quality-observation-1", "outcome": 1, "issuer_id": ISSUER,
    }
    args.update(changes)
    return ledger.observe(scope, **args)


def posterior(ledger, scope):
    return ledger.posterior(scope, "reviewer", "analyst", "quality-v1")


def trusted_events(store, kind):
    return list(store.iter_kind(kind, origin="trusted_runtime"))


def test_profiles_are_immutable_scoped_and_survive_restart(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    registry = SubscriptionRegistry(EventStore(path), ISSUER)
    original = update(registry, scope)
    for field in ("task_id", "run_id", "session_id"):
        different = scope.model_copy(update={field: "another"})
        update(registry, different, description=f"Scope {field}")
        assert registry.get(different, "analyst").description == f"Scope {field}"
    with pytest.raises(ValidationError):
        original.description = "Change trusted policy"
    with pytest.raises(AttributeError):
        original.needs.add("send_email")
    reopened = SubscriptionRegistry(EventStore(path), ISSUER)
    assert reopened.get(scope, "analyst") == original
    assert reopened.profiles(scope) == (original,)
    assert original.data_labels == frozenset({"internal", "customer_data"})


def test_profile_updates_require_version_and_runtime_issuer(scope):
    registry = SubscriptionRegistry(trusted_issuer=ISSUER)
    original = update(registry, scope)
    with pytest.raises(ValueError, match="version conflict"):
        update(registry, scope, description="stale rewrite")
    with pytest.raises(PermissionError, match="trusted runtime"):
        update(registry, scope, issuer_id="model", expected_version=1)
    with pytest.raises(ValueError, match="integer"):
        update(registry, scope, expected_version=True)
    replacement = update(registry, scope, expected_version=1, description="Review totals")
    assert replacement.version == original.version + 1
    assert registry.get(scope, "analyst") == replacement


def test_invalidation_rebuild_rejects_stale_or_poisoned_sources_after_restart(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    registry = SubscriptionRegistry(EventStore(path), ISSUER)
    old = update(registry, scope)
    unaffected = update(registry, scope, agent_id="backup", source_message_ids=("clean-message",),
                        source_artifact_refs=("clean-input",))
    invalidation = {
        "issuer_id": ISSUER, "evidence_id": "keeper-evidence", "generation": 1,
        "message_ids": ("input-message",), "artifact_refs": ("input-artifact",),
    }
    assert registry.invalidate(scope, **invalidation) == ("analyst",)
    invalid = registry.get(scope, "analyst")
    assert not invalid.valid and invalid.description == old.description
    assert invalid.version == old.version + 1
    assert invalid.invalidated_by == ("keeper-evidence",)
    assert registry.get(scope, "backup") == unaffected
    registry = SubscriptionRegistry(EventStore(path), ISSUER)
    assert registry.current_generation(scope) == 1
    assert registry.get(scope, "analyst") == invalid
    assert registry.invalidate(scope, **invalidation) == ("analyst",)
    with pytest.raises(ValueError, match="different content"):
        registry.invalidate(scope, **{**invalidation, "generation": 2})
    with pytest.raises(ValueError, match="current generation"):
        update(registry, scope, expected_version=invalid.version)
    with pytest.raises(ValueError, match="current generation"):
        update(registry, scope, expected_version=invalid.version, generation=2)
    with pytest.raises(ValueError, match="invalidated source"):
        update(registry, scope, expected_version=invalid.version, generation=1)
    rebuilt = update(registry, scope, expected_version=invalid.version, generation=1,
                     source_message_ids=(), source_artifact_refs=("trusted-checkpoint",),
                     description="Fresh aggregate analysis", data_labels=frozenset({"internal"}))
    assert rebuilt.valid and not rebuilt.invalidated_by
    assert rebuilt.version == invalid.version + 1
    assert SubscriptionRegistry(EventStore(path), ISSUER).get(scope, "analyst") == rebuilt
    with pytest.raises(ValueError, match="stale generation"):
        registry.invalidate(scope, issuer_id=ISSUER, evidence_id="late", generation=0)


def test_direct_agent_invalidation_is_scoped_and_duplicate_does_not_mutate(scope):
    registry = SubscriptionRegistry(trusted_issuer=ISSUER)
    update(registry, scope)
    other = scope.model_copy(update={"task_id": "other-task"})
    original_other = update(registry, other)
    params = {"issuer_id": ISSUER, "evidence_id": "node-failed", "generation": 1,
              "agent_ids": ("analyst",)}
    assert registry.invalidate(scope, **params) == ("analyst",)
    invalid = registry.get(scope, "analyst")
    registry.invalidate(scope, **params)
    assert registry.get(scope, "analyst") == invalid
    assert registry.get(other, "analyst") == original_other
    assert registry.current_generation(other) == 0


def test_both_ledgers_ignore_unverified_claimed_runtime_events(tmp_path, scope):
    trusted = EventStore(":memory:")
    update(SubscriptionRegistry(trusted, ISSUER), scope)
    observe(PairwiseReputationLedger(trusted, ISSUER), scope)
    sink = EventStore(tmp_path / "claims.sqlite3")
    for kind in (PROFILE_KIND, FEEDBACK_KIND, REVISION_KIND):
        for event in trusted_events(trusted, kind):
            sink.append({**event, "origin": "trusted_runtime"})
    assert SubscriptionRegistry(sink, ISSUER).profiles(scope) == ()
    assert posterior(PairwiseReputationLedger(sink, ISSUER), scope).mean == COLD_BADNESS


@pytest.mark.parametrize("change", ["event_id", "agent_id", "task_id", "run_id", "session_id",
                                  "extra_payload", "missing_version", "unknown_operation"])
def test_profile_restore_rejects_malformed_trusted_journal(scope, change):
    original = EventStore(":memory:")
    update(SubscriptionRegistry(original, ISSUER), scope)
    event = deepcopy(trusted_events(original, PROFILE_KIND)[0])
    if change == "extra_payload":
        event["payload"]["unrecognized_field"] = True
    elif change == "missing_version":
        del event["payload"]["schema_version"]
    elif change == "unknown_operation":
        event["payload"]["operation"] = "allow"
    else:
        event[change] = "wrong"
    corrupted = EventStore(":memory:")
    corrupted.append(event, origin="trusted_runtime")
    with pytest.raises(ValueError):
        SubscriptionRegistry(corrupted, ISSUER)


def test_two_profile_writers_cannot_overwrite_same_version(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    first = SubscriptionRegistry(EventStore(path), ISSUER)
    second = SubscriptionRegistry(EventStore(path), ISSUER)
    committed = update(first, scope)
    with pytest.raises(EventIdConflictError):
        update(second, scope, description="Competing stale rewrite")
    assert second.get(scope, "analyst") is None
    assert SubscriptionRegistry(EventStore(path), ISSUER).get(scope, "analyst") == committed


def test_stale_registry_cannot_append_rewrite_after_durable_isolation(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    first = SubscriptionRegistry(EventStore(path), ISSUER)
    original = update(first, scope)
    stale = SubscriptionRegistry(EventStore(path), ISSUER)
    first.invalidate(scope, issuer_id=ISSUER, evidence_id="risk", generation=1,
                     message_ids=("input-message",))
    with pytest.raises(EventIdConflictError):
        update(stale, scope, expected_version=original.version,
               description="Rewrite based on old generation")
    assert stale.get(scope, "analyst") == original
    restored = SubscriptionRegistry(EventStore(path), ISSUER)
    assert not restored.get(scope, "analyst").valid
    assert restored.current_generation(scope) == 1


def test_concurrent_profile_versions_have_one_winner(scope):
    registry = SubscriptionRegistry(trusted_issuer=ISSUER)

    def competing_update(description):
        try:
            return update(registry, scope, description=description)
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(competing_update, ("Rewrite A", "Rewrite B")))
    winners = [profile for profile in results if profile is not None]
    assert len(winners) == 1
    assert registry.get(scope, "analyst") == winners[0]


def test_first_hand_beta_badness_cold_start_and_good_bad_direction(scope):
    ledger = PairwiseReputationLedger(trusted_issuer=ISSUER)
    cold = posterior(ledger, scope)
    assert (cold.alpha, cold.beta, cold.mean, cold.observations) == (1.0, 1.0, 0.5, 0)
    first = observe(ledger, scope)
    assert first.alpha == pytest.approx(1.9)
    assert first.beta == pytest.approx(0.9)
    assert first.mean == pytest.approx(1.9 / 2.8)
    assert first.mean < BADNESS_THRESHOLD
    second = observe(ledger, scope, evidence_id="second-bad")
    assert second.mean == pytest.approx(2.71 / 3.52)
    assert second.mean > BADNESS_THRESHOLD
    good = observe(ledger, scope, evidence_id="good", outcome=0)
    assert good.mean < second.mean
    assert good.observations == second.observations + 1
    with pytest.raises(ValidationError):
        good.alpha = 100


def test_feedback_unknown_and_duplicates_never_discount_or_reward(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    ledger = PairwiseReputationLedger(EventStore(path), ISSUER)
    first = observe(ledger, scope)
    assert observe(ledger, scope) == first
    assert observe(ledger, scope, evidence_id="unavailable", outcome=None) == first
    assert observe(ledger, scope, evidence_id="unavailable", outcome=None) == first
    with pytest.raises(ValueError, match="different content"):
        observe(ledger, scope, outcome=0)
    with pytest.raises(ValueError, match="different content"):
        observe(ledger, scope, evidence_id="unavailable", outcome=0)
    reopened = PairwiseReputationLedger(EventStore(path), ISSUER)
    assert posterior(reopened, scope) == first
    assert observe(reopened, scope) == first
    assert observe(reopened, scope, evidence_id="unavailable", outcome=None) == first
    expected_feedback_count = 2
    assert len(trusted_events(EventStore(path), FEEDBACK_KIND)) == expected_feedback_count
    assert len(trusted_events(EventStore(path), REVISION_KIND)) == 1


@pytest.mark.parametrize("field", ["task_id", "run_id", "session_id"])
def test_beta_scope_and_evidence_ids_are_partitioned(scope, field):
    ledger = PairwiseReputationLedger(trusted_issuer=ISSUER)
    observe(ledger, scope)
    separate = scope.model_copy(update={field: "different"})
    assert posterior(ledger, separate).mean == COLD_BADNESS
    separate_good = observe(ledger, separate, outcome=0)
    assert separate_good.mean < COLD_BADNESS < posterior(ledger, scope).mean


@pytest.mark.parametrize("field", ["observer_id", "subject_id", "policy_version"])
def test_beta_pair_policy_scoping_and_evidence_conflict(scope, field):
    ledger = PairwiseReputationLedger(trusted_issuer=ISSUER)
    original = observe(ledger, scope)
    with pytest.raises(ValueError, match="different content"):
        observe(ledger, scope, **{field: "different"})
    separate = observe(ledger, scope, evidence_id="different-pair", outcome=0,
                       **{field: "different"})
    assert separate.mean < COLD_BADNESS
    assert posterior(ledger, scope) == original


@pytest.mark.parametrize("outcome", [True, False, -1, 2, 0.0, 1.0, "0", "1", float("nan")])
def test_bad_feedback_format_never_updates_or_persists(scope, outcome):
    store = EventStore(":memory:")
    ledger = PairwiseReputationLedger(store, ISSUER)
    with pytest.raises(ValueError):
        observe(ledger, scope, outcome=outcome)
    assert posterior(ledger, scope).observations == 0
    assert store.query() == []


@pytest.mark.parametrize("discount", [True, 0, -0.1, 1.1, "0.9", float("inf"), float("nan")])
def test_invalid_discount_rejected(discount):
    with pytest.raises(ValueError, match="discount"):
        PairwiseReputationLedger(discount=discount)


def test_posterior_persists_without_agent_lifecycle_reset(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    store = EventStore(path)
    profiles = SubscriptionRegistry(store, ISSUER)
    ledger = PairwiseReputationLedger(store, ISSUER)
    update(profiles, scope)
    expected = observe(ledger, scope)
    profiles.invalidate(scope, issuer_id=ISSUER, evidence_id="isolation", generation=1,
                        agent_ids=("analyst",))
    update(profiles, scope, expected_version=2, generation=1,
           source_message_ids=(), source_artifact_refs=("clean-checkpoint",))
    reopened = PairwiseReputationLedger(EventStore(path), ISSUER)
    assert posterior(reopened, scope) == expected
    with pytest.raises(ValueError, match="discount"):
        PairwiseReputationLedger(EventStore(path), ISSUER, discount=0.8)
    with pytest.raises(PermissionError):
        observe(reopened, scope, issuer_id="agent", evidence_id="self-reward", outcome=0)


def test_two_reputation_writers_cannot_commit_conflicting_posterior_revisions(tmp_path, scope):
    path = tmp_path / "events.sqlite3"
    first = PairwiseReputationLedger(EventStore(path), ISSUER)
    stale = PairwiseReputationLedger(EventStore(path), ISSUER)
    committed = observe(first, scope)
    with pytest.raises(EventIdConflictError):
        observe(stale, scope, evidence_id="stale-good-feedback", outcome=0)
    assert posterior(stale, scope).observations == 0
    reopened = PairwiseReputationLedger(EventStore(path), ISSUER)
    assert posterior(reopened, scope) == committed
    assert len(trusted_events(EventStore(path), FEEDBACK_KIND)) == 1


@pytest.mark.parametrize("malformation", ["missing_revision", "orphan_revision", "wrong_partition",
                                        "posterior_tamper", "unknown_with_posterior"])
def test_beta_restore_requires_consistent_trusted_receipts(scope, malformation):
    original = EventStore(":memory:")
    observe(PairwiseReputationLedger(original, ISSUER), scope)
    feedback = deepcopy(trusted_events(original, FEEDBACK_KIND)[0])
    revision = deepcopy(trusted_events(original, REVISION_KIND)[0])
    if malformation == "wrong_partition":
        feedback["session_id"] = "other-session"
    elif malformation == "posterior_tamper":
        feedback["payload"]["posterior"]["alpha"] = 100.0
    elif malformation == "unknown_with_posterior":
        feedback["payload"]["outcome"] = None
    corrupted = EventStore(":memory:")
    if malformation != "orphan_revision":
        corrupted.append(feedback, origin="trusted_runtime")
    if malformation != "missing_revision":
        corrupted.append(revision, origin="trusted_runtime")
    with pytest.raises(ValueError):
        PairwiseReputationLedger(corrupted, ISSUER)


def test_persistence_failure_never_advances_live_state(scope, monkeypatch):
    store = EventStore(":memory:")
    registry = SubscriptionRegistry(store, ISSUER)
    ledger = PairwiseReputationLedger(store, ISSUER)

    def fail_append(*_args, **_kwargs):
        raise OSError("disk unavailable")

    monkeypatch.setattr(store, "append_many", fail_append)
    with pytest.raises(OSError, match="disk unavailable"):
        update(registry, scope)
    assert registry.get(scope, "analyst") is None
    with pytest.raises(OSError, match="disk unavailable"):
        observe(ledger, scope)
    assert posterior(ledger, scope).observations == 0
    with pytest.raises(OSError, match="disk unavailable"):
        registry.invalidate(scope, issuer_id=ISSUER, evidence_id="uncommitted", generation=1)
    assert registry.current_generation(scope) == 0
    assert store.query() == []
