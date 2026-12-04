"""Scoped subscription and first-hand RAPS state for a trusted local runtime.

Callers bind identities and validate source/observation ownership before invoking
these ledgers. An issuer string and ``trusted_runtime`` journal origin are local
API boundaries, not authentication against arbitrary Python or database writers.
No model output may write these ledgers directly. One runtime owns each ledger;
its lock also lets the broker validate a stable snapshot before delivery.
"""

from __future__ import annotations

import hashlib
import json
import math
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from clawkeeper_core.event_store import EventStore

Identifier = Annotated[str, Field(strict=True, min_length=1)]
NonnegativeInt = Annotated[int, Field(strict=True, ge=0)]
PositiveInt = Annotated[int, Field(strict=True, ge=1)]
PositiveFloat = Annotated[float, Field(strict=True, gt=0, allow_inf_nan=False)]
SchemaVersion = Annotated[int, Field(strict=True, ge=1, le=1)]
PROFILE_KIND = "raps_subscription"
FEEDBACK_KIND = "raps_first_hand_feedback"
REVISION_KIND = "raps_posterior_revision"


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RapsScope(_Record):
    task_id: Identifier
    run_id: Identifier
    session_id: Identifier

    @field_validator("task_id", "run_id", "session_id")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("scope identity cannot be blank")
        return value


class SubscriptionProfile(_Record):
    scope: RapsScope
    agent_id: Identifier
    version: PositiveInt
    description: Identifier
    needs: frozenset[Identifier]
    source_message_ids: tuple[Identifier, ...] = ()
    source_artifact_refs: tuple[Identifier, ...] = ()
    data_labels: frozenset[Identifier] = frozenset()
    generation: NonnegativeInt = 0
    valid: Annotated[bool, Field(strict=True)] = True
    invalidated_by: tuple[Identifier, ...] = ()


class BetaPosterior(_Record):
    scope: RapsScope
    observer_id: Identifier
    subject_id: Identifier
    policy_version: Identifier
    alpha: PositiveFloat = 1.0
    beta: PositiveFloat = 1.0
    version: NonnegativeInt = 0

    @property
    def mean(self) -> float:
        """Posterior badness: lower is better; unknown is not a good observation."""
        return self.alpha / (self.alpha + self.beta)

    @property
    def observations(self) -> int:
        return self.version


class _ProfileUpdate(_Record):
    schema_version: SchemaVersion = 1
    operation: Literal["update"] = "update"
    revision: PositiveInt
    expected_version: NonnegativeInt
    profile: SubscriptionProfile


class _Invalidation(_Record):
    schema_version: SchemaVersion = 1
    operation: Literal["invalidate"] = "invalidate"
    revision: PositiveInt
    scope: RapsScope
    evidence_id: Identifier
    message_ids: tuple[Identifier, ...] = ()
    artifact_refs: tuple[Identifier, ...] = ()
    agent_ids: tuple[Identifier, ...] = ()
    generation: NonnegativeInt


class _Feedback(_Record):
    schema_version: SchemaVersion = 1
    scope: RapsScope
    observer_id: Identifier
    subject_id: Identifier
    policy_version: Identifier
    evidence_id: Identifier
    outcome: Annotated[int, Field(strict=True, ge=0, le=1)] | None
    discount: Annotated[float, Field(strict=True, gt=0, le=1, allow_inf_nan=False)]
    posterior: BetaPosterior | None = None


def _identifier(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value


def _event_id(prefix: str, *parts: object) -> str:
    values = [part.model_dump(mode="json") if isinstance(part, BaseModel) else part
              for part in parts]
    digest = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
    return f"{prefix}:{digest}"


def _payload(record: BaseModel) -> dict[str, Any]:
    # Canonicalize sets for stable duplicate-event content, including across restart.
    def normalize(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: normalize(item) for key, item in value.items()}
        if isinstance(value, (set, frozenset)):
            return sorted(value)
        if isinstance(value, (tuple, list)):
            return [normalize(item) for item in value]
        return value

    return normalize(record.model_dump())


class _Journal:
    def __init__(self, event_store: EventStore | None, trusted_issuer: str):
        self.event_store = event_store
        self.trusted_issuer = _identifier(trusted_issuer, "trusted_issuer")
        self._lock = threading.RLock()
        if event_store is not None and not all(callable(getattr(event_store, name, None))
                                               for name in ("snapshot_sequence", "iter_kind", "append_many")):
            raise TypeError("RAPS persistence requires trusted snapshots and atomic writes")

    @contextmanager
    def locked(self) -> Iterator[None]:
        with self._lock:
            yield

    def _require_issuer(self, issuer_id: str) -> None:
        if issuer_id != self.trusted_issuer:
            raise PermissionError("only the configured trusted runtime may update RAPS state")

    def _event(self, kind: str, event_id: str, scope: RapsScope,
               payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "event_id": event_id, "kind": kind, "agent_id": self.trusted_issuer,
            **scope.model_dump(), "payload": payload,
        }

    def _check_event(self, event: dict[str, Any], expected: dict[str, Any]) -> None:
        if any(event.get(key) != value for key, value in expected.items()):
            raise ValueError("stored RAPS event has an invalid identity or partition")

    def _append(self, events: list[dict[str, Any]]) -> None:
        if self.event_store is not None:
            self.event_store.append_many(events, origin="trusted_runtime")


class SubscriptionRegistry(_Journal):
    """Versioned profiles; dependencies are validated by the calling broker.

    Invalidation increments affected profile versions and remembers poisoned
    sources. A subsequent update must use the current version and generation,
    and supply rebuilt sources. Labels are runtime-classified inputs; this store
    does not infer that an arbitrary description is a safe declassification.
    """

    def __init__(self, event_store: EventStore | None = None,
                 trusted_issuer: str = "clawkeeper-runtime"):
        super().__init__(event_store, trusted_issuer)
        self._profiles: dict[tuple[RapsScope, str], SubscriptionProfile] = {}
        self._revisions: dict[RapsScope, int] = {}
        self._generations: dict[RapsScope, int] = {}
        self._invalid_messages: dict[RapsScope, set[str]] = {}
        self._invalid_artifacts: dict[RapsScope, set[str]] = {}
        self._invalidations: dict[tuple[RapsScope, str], _Invalidation] = {}
        self._affected: dict[tuple[RapsScope, str], tuple[str, ...]] = {}
        self._restore()

    def get(self, scope: RapsScope, agent_id: str) -> SubscriptionProfile | None:
        with self._lock:
            return self._profiles.get((scope, agent_id))

    def profiles(self, scope: RapsScope) -> tuple[SubscriptionProfile, ...]:
        """Include invalid/old-generation records for audit; broker must filter them."""
        with self._lock:
            return tuple(sorted((profile for (key, _), profile in self._profiles.items()
                                 if key == scope), key=lambda profile: profile.agent_id))

    def current_generation(self, scope: RapsScope) -> int:
        with self._lock:
            return self._generations.get(scope, 0)

    def update(
        self, scope: RapsScope, *, agent_id: str, issuer_id: str,
        expected_version: int, description: str, needs: frozenset[str] | set[str],
        source_message_ids: tuple[str, ...] = (), source_artifact_refs: tuple[str, ...] = (),
        data_labels: frozenset[str] = frozenset(), generation: int = 0,
    ) -> SubscriptionProfile:
        self._require_issuer(issuer_id)
        if isinstance(expected_version, bool) or not isinstance(expected_version, int):
            raise ValueError("expected_version must be an integer")
        profile = SubscriptionProfile(
            scope=scope, agent_id=agent_id, version=expected_version + 1,
            description=description, needs=needs, source_message_ids=source_message_ids,
            source_artifact_refs=source_artifact_refs, data_labels=data_labels,
            generation=generation,
        )
        with self._lock:
            update = _ProfileUpdate(expected_version=expected_version, profile=profile,
                                    revision=self._revisions.get(scope, 0) + 1)
            self._validate_update(update)
            self._append([self._update_event(update)])
            self._profiles[(scope, agent_id)] = profile
            self._revisions[scope] = update.revision
            return profile

    def invalidate(
        self, scope: RapsScope, *, issuer_id: str, evidence_id: str,
        generation: int, message_ids: tuple[str, ...] = (),
        artifact_refs: tuple[str, ...] = (), agent_ids: tuple[str, ...] = (),
    ) -> tuple[str, ...]:
        self._require_issuer(issuer_id)
        with self._lock:
            invalidation = _Invalidation(
                scope=scope, evidence_id=evidence_id, generation=generation,
                message_ids=message_ids, artifact_refs=artifact_refs, agent_ids=agent_ids,
                revision=self._revisions.get(scope, 0) + 1,
            )
            key = (scope, evidence_id)
            old = self._invalidations.get(key)
            if old is not None:
                if old.model_copy(update={"revision": invalidation.revision}) != invalidation:
                    raise ValueError("invalidation evidence reused with different content")
                return self._affected[key]
            if generation < self.current_generation(scope):
                raise ValueError("invalidation belongs to a stale generation")
            self._append([self._invalidation_event(invalidation)])
            return self._apply_invalidation(invalidation)

    def _validate_update(self, update: _ProfileUpdate) -> None:
        profile = update.profile
        if update.revision != self._revisions.get(profile.scope, 0) + 1:
            raise ValueError("stored subscription revision is out of order")
        old = self._profiles.get((profile.scope, profile.agent_id))
        actual_version = old.version if old is not None else 0
        if update.expected_version != actual_version or profile.version != actual_version + 1:
            raise ValueError("subscription version conflict")
        if profile.generation != self.current_generation(profile.scope):
            raise ValueError("subscription does not match the current generation")
        if not profile.valid or profile.invalidated_by:
            raise ValueError("profile updates cannot invent invalidation state")
        if (set(profile.source_message_ids) & self._invalid_messages.get(profile.scope, set())
                or set(profile.source_artifact_refs) & self._invalid_artifacts.get(profile.scope, set())):
            raise ValueError("rebuilt profile references an invalidated source")

    def _update_event(self, update: _ProfileUpdate) -> dict[str, Any]:
        profile = update.profile
        return self._event(
            PROFILE_KIND, _event_id("raps-subscription", profile.scope, update.revision),
            profile.scope, _payload(update),
        )

    def _invalidation_event(self, invalidation: _Invalidation) -> dict[str, Any]:
        return self._event(
            PROFILE_KIND, _event_id("raps-subscription", invalidation.scope, invalidation.revision),
            invalidation.scope, _payload(invalidation),
        )

    def _apply_invalidation(self, invalidation: _Invalidation) -> tuple[str, ...]:
        scope = invalidation.scope
        if invalidation.revision != self._revisions.get(scope, 0) + 1:
            raise ValueError("stored subscription revision is out of order")
        if invalidation.generation < self.current_generation(scope):
            raise ValueError("stored invalidation belongs to a stale generation")
        key = (scope, invalidation.evidence_id)
        if key in self._invalidations:
            raise ValueError("stored invalidation evidence is duplicated")
        affected = []
        for profile in self.profiles(scope):
            if (profile.agent_id in invalidation.agent_ids
                    or set(profile.source_message_ids) & set(invalidation.message_ids)
                    or set(profile.source_artifact_refs) & set(invalidation.artifact_refs)):
                invalid = profile.model_copy(update={
                    "version": profile.version + 1, "valid": False,
                    "invalidated_by": (*profile.invalidated_by, invalidation.evidence_id),
                })
                self._profiles[(scope, profile.agent_id)] = invalid
                affected.append(profile.agent_id)
        self._generations[scope] = invalidation.generation
        self._invalid_messages.setdefault(scope, set()).update(invalidation.message_ids)
        self._invalid_artifacts.setdefault(scope, set()).update(invalidation.artifact_refs)
        self._invalidations[key] = invalidation
        self._affected[key] = tuple(affected)
        self._revisions[scope] = invalidation.revision
        return tuple(affected)

    def _restore(self) -> None:
        if self.event_store is None:
            return
        snapshot = self.event_store.snapshot_sequence()
        for event in self.event_store.iter_kind(
            PROFILE_KIND, origin="trusted_runtime", up_to_sequence=snapshot,
        ):
            payload = event["payload"]
            if payload.get("operation") == "update":
                update = _ProfileUpdate.model_validate(payload)
                expected = self._update_event(update)
                self._check_event(event, expected)
                self._validate_update(update)
                self._profiles[(update.profile.scope, update.profile.agent_id)] = update.profile
                self._revisions[update.profile.scope] = update.revision
            elif payload.get("operation") == "invalidate":
                invalidation = _Invalidation.model_validate(payload)
                expected = self._invalidation_event(invalidation)
                self._check_event(event, expected)
                self._apply_invalidation(invalidation)
            else:
                raise ValueError("stored subscription has an unknown operation")


class PairwiseReputationLedger(_Journal):
    """First-hand discounted Beta badness; no second-hand witness aggregation.

    ``outcome=1`` means observed badness, ``0`` means observed good quality, and
    ``None`` means unavailable. Unknown feedback is journaled/deduplicated but
    never discounts or increments a posterior. Agent lifecycle does not reset it.
    """

    def __init__(self, event_store: EventStore | None = None,
                 trusted_issuer: str = "clawkeeper-runtime", *, discount: float = 0.9):
        super().__init__(event_store, trusted_issuer)
        if (isinstance(discount, bool) or not isinstance(discount, (int, float))
                or not math.isfinite(discount) or not 0 < discount <= 1):
            raise ValueError("discount must be finite and in (0, 1]")
        self.discount = float(discount)
        self._posteriors: dict[tuple[RapsScope, str, str, str], BetaPosterior] = {}
        self._feedback: dict[tuple[RapsScope, str], _Feedback] = {}
        self._restore()

    def posterior(self, scope: RapsScope, observer_id: str, subject_id: str,
                  policy_version: str = "1") -> BetaPosterior:
        with self._lock:
            prior = BetaPosterior(scope=scope, observer_id=observer_id,
                                  subject_id=subject_id, policy_version=policy_version)
            return self._posteriors.get(self._key(prior), prior)

    def observe(
        self, scope: RapsScope, *, observer_id: str, subject_id: str,
        evidence_id: str, outcome: int | None, issuer_id: str, policy_version: str = "1",
    ) -> BetaPosterior:
        self._require_issuer(issuer_id)
        feedback = _Feedback(
            scope=scope, observer_id=observer_id, subject_id=subject_id,
            policy_version=policy_version, evidence_id=evidence_id,
            outcome=outcome, discount=self.discount,
        )
        with self._lock:
            current = self.posterior(scope, observer_id, subject_id, policy_version)
            old = self._feedback.get((scope, evidence_id))
            if old is not None:
                if old.model_copy(update={"posterior": None}) != feedback:
                    raise ValueError("feedback evidence reused with different content")
                return current
            if outcome is not None:
                feedback = feedback.model_copy(update={"posterior": self._next(current, outcome)})
            events = [self._feedback_event(feedback)]
            if feedback.posterior is not None:
                events.append(self._revision_event(feedback))
            # Revision IDs provide a durable compare-and-set: two stale writers
            # cannot both commit different updates at the same posterior version.
            self._append(events)
            self._apply_feedback(feedback)
            return self.posterior(scope, observer_id, subject_id, policy_version)

    @staticmethod
    def _key(posterior: BetaPosterior) -> tuple[RapsScope, str, str, str]:
        return (posterior.scope, posterior.observer_id, posterior.subject_id, posterior.policy_version)

    def _next(self, current: BetaPosterior, outcome: int) -> BetaPosterior:
        return BetaPosterior(**{**current.model_dump(),
            "alpha": self.discount * current.alpha + outcome,
            "beta": self.discount * current.beta + (1 - outcome),
            "version": current.version + 1,
        })

    def _feedback_event(self, feedback: _Feedback) -> dict[str, Any]:
        return self._event(
            FEEDBACK_KIND, _event_id("raps-feedback", feedback.scope, feedback.evidence_id),
            feedback.scope, _payload(feedback),
        )

    def _revision_event(self, feedback: _Feedback) -> dict[str, Any]:
        posterior = feedback.posterior
        if posterior is None:
            raise ValueError("unknown feedback cannot have a posterior revision")
        return self._event(
            REVISION_KIND, _event_id("raps-beta", posterior.scope, posterior.observer_id,
                                     posterior.subject_id, posterior.policy_version, posterior.version),
            feedback.scope, {"feedback_event_id": self._feedback_event(feedback)["event_id"]},
        )

    def _apply_feedback(self, feedback: _Feedback) -> None:
        if feedback.discount != self.discount:
            raise ValueError("stored feedback discount differs from the configured policy")
        key = (feedback.scope, feedback.evidence_id)
        if key in self._feedback:
            raise ValueError("stored feedback evidence is duplicated")
        current = self.posterior(feedback.scope, feedback.observer_id,
                                 feedback.subject_id, feedback.policy_version)
        expected = self._next(current, feedback.outcome) if feedback.outcome is not None else None
        if feedback.posterior != expected:
            raise ValueError("stored feedback has an inconsistent posterior transition")
        self._feedback[key] = feedback
        if expected is not None:
            self._posteriors[self._key(expected)] = expected

    def _restore(self) -> None:
        if self.event_store is None:
            return
        snapshot = self.event_store.snapshot_sequence()
        revisions = {event["event_id"]: event for event in self.event_store.iter_kind(
            REVISION_KIND, origin="trusted_runtime", up_to_sequence=snapshot,
        )}
        for event in self.event_store.iter_kind(
            FEEDBACK_KIND, origin="trusted_runtime", up_to_sequence=snapshot,
        ):
            feedback = _Feedback.model_validate(event["payload"])
            expected = self._feedback_event(feedback)
            self._check_event(event, expected)
            if feedback.posterior is not None:
                revision = self._revision_event(feedback)
                stored = revisions.pop(revision["event_id"], None)
                if stored is None or any(stored.get(key) != value for key, value in revision.items()):
                    raise ValueError("stored feedback lacks its atomic posterior revision")
            self._apply_feedback(feedback)
        if revisions:
            raise ValueError("stored posterior revision has no matching feedback")
