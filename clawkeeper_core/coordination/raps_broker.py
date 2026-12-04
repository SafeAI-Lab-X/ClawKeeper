"""Scoped RAPS selection on top of the existing trusted delivery boundary."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass

from clawkeeper_core.coordination.authorization import AuthorizationError
from clawkeeper_core.coordination.broker import DeliverySelection, LocalBroker
from clawkeeper_core.coordination.policies import SemanticMatcher
from clawkeeper_core.coordination.policy_calls import bounded_policy_call
from clawkeeper_core.coordination.raps_state import (
    PairwiseReputationLedger,
    RapsScope,
    SubscriptionProfile,
    SubscriptionRegistry,
)
from clawkeeper_core.coordination.schemas import MessageEnvelope, RouteDecision

MAX_FANOUT = 5


@dataclass(frozen=True)
class PublicationReceipt:
    publication_id: str
    decisions: tuple[RouteDecision, ...]
    messages: tuple[MessageEnvelope, ...]
    excluded: dict[str, str]


class RapsBroker:
    """Trusted host facade; policy callbacks cannot expand the allowed candidate set.

    One shared LocalBroker owns enforcement, budgets and receipts. Slow matching
    runs outside its lock. Each selected recipient is then committed through
    LocalBroker with a versioned subscription check, rather than a second gate.
    """

    def __init__(
        self, broker: LocalBroker, subscriptions: SubscriptionRegistry,
        reputation: PairwiseReputationLedger, matcher: SemanticMatcher, *,
        fanout: int = 1, similarity_threshold: float = 0.0,
        risk_threshold: float = 0.7, policy_version: str = "raps-firsthand-v1",
        fixed_order: tuple[str, ...] = (), use_reputation: bool = True,
        policy_timeout_s: float = 10.0,
        allow_model_data: bool = False, model_recipient_id: str | None = None,
        max_policy_calls: int = 256,
    ):
        if type(fanout) is not int or not 1 <= fanout <= MAX_FANOUT:
            raise ValueError("fanout must be between one and five")
        if not all(math.isfinite(x) and 0 <= x <= 1
                   for x in (similarity_threshold, risk_threshold)):
            raise ValueError("routing thresholds must be finite probabilities")
        self.broker = broker
        self.subscriptions = subscriptions
        self.reputation = reputation
        self.matcher = matcher
        self.fanout = fanout
        self.similarity_threshold = similarity_threshold
        self.risk_threshold = risk_threshold
        self.policy_version = policy_version
        self.fixed_order = fixed_order
        self.use_reputation = use_reputation
        if not math.isfinite(policy_timeout_s) or policy_timeout_s <= 0:
            raise ValueError("policy timeout must be finite and positive")
        self.policy_timeout_s = policy_timeout_s
        self.allow_model_data = allow_model_data
        self.model_recipient_id = model_recipient_id
        if type(max_policy_calls) is not int or max_policy_calls < 1:
            raise ValueError("policy call budget must be a positive integer")
        self.max_policy_calls = max_policy_calls
        self._policy_calls: dict[RapsScope, int] = {}
        self._plans: dict[str, dict] = {}
        if broker.event_store is not None:
            for event in broker.event_store.iter_kind("raps_matching_reserved", origin="trusted_runtime"):
                scope = RapsScope(task_id=event["task_id"], run_id=event["run_id"],
                                  session_id=event["session_id"])
                count = self._policy_calls.get(scope, 0) + 1
                if (event["agent_id"] != broker.ledger.trusted_issuer
                        or event["payload"].get("ordinal") != count):
                    raise ValueError("invalid persisted matching budget")
                self._policy_calls[scope] = count
            for event in broker.event_store.iter_kind("raps_publication", origin="trusted_runtime"):
                plan = event["payload"]
                if (event["agent_id"] != broker.ledger.trusted_issuer
                        or event["task_id"] != plan["task_id"]
                        or event["run_id"] != plan["run_id"]
                        or event["session_id"] != plan["session_id"]
                        or event["event_id"] != plan["publication_id"]):
                    raise ValueError("invalid persisted publication identity")
                self._plans[event["event_id"]] = plan

    def source_labels(
        self, scope: RapsScope, *, messages: tuple[str, ...] = (),
        artifacts: tuple[str, ...] = (),
    ) -> frozenset[str]:
        labels: set[str] = set()
        generation = self.broker._generation.get(scope.task_id, 0)
        for mid in messages:
            message = self.broker.messages.get(mid)
            if (message is None or mid in self.broker.invalidated_messages
                    or (message.task_id, message.run_id, message.session_id)
                    != (scope.task_id, scope.run_id, scope.session_id)
                    or message.generation != generation):
                raise AuthorizationError("profile/message source is invalid or belongs to another scope")
            labels.update(message.data_labels)
        for ref in artifacts:
            record = self.broker.artifact_classifications.get(scope.task_id, {}).get(ref)
            if (record is None or ref in self.broker.invalidated_artifacts.get(scope.task_id, set())
                    or record["run_id"] not in (None, scope.run_id)
                    or record["session_id"] not in (None, scope.session_id)
                    or record["generation"] not in (None, generation)):
                raise AuthorizationError("profile/artifact source is invalid or belongs to another scope")
            labels.update(record["labels"])
        return frozenset(labels)

    def update_subscription(
        self, scope: RapsScope, *, agent_id: str, description: str,
        needs: frozenset[str], expected_version: int,
        source_message_ids: tuple[str, ...] = (), source_artifact_refs: tuple[str, ...] = (),
        data_labels: frozenset[str] = frozenset(),
    ) -> SubscriptionProfile:
        with self.broker._lock, self.broker.ledger.locked(), self.subscriptions.locked():
            node = self.broker.agents.get(agent_id)
            if node is None or not node.active or node.is_quarantined(scope.task_id):
                raise AuthorizationError("subscription owner is not active")
            if not needs.issubset(node.capabilities):
                raise AuthorizationError("subscription cannot create capabilities")
            labels = data_labels | self.source_labels(
                scope, messages=source_message_ids, artifacts=source_artifact_refs,
            )
            old = self.subscriptions.get(scope, agent_id)
            if old is not None and not old.valid:
                raise AuthorizationError("invalidated profile requires trusted recovery")
            if any(self.broker.messages[mid].recipient_id != agent_id for mid in source_message_ids):
                raise AuthorizationError("profile source was not delivered to its owner")
            # A rewrite of a live profile inherits its entire source dependency.
            if old is not None and old.valid:
                source_message_ids = tuple(dict.fromkeys((*old.source_message_ids, *source_message_ids)))
                source_artifact_refs = tuple(dict.fromkeys((*old.source_artifact_refs, *source_artifact_refs)))
                labels |= old.data_labels | self.source_labels(
                    scope, messages=source_message_ids, artifacts=source_artifact_refs,
                )
            self.broker.ledger.require(
                node.grant_for(scope.task_id), subject_id=agent_id, task_id=scope.task_id,
                action="message", data_labels=labels,
            )
            return self.subscriptions.update(
                scope, agent_id=agent_id, issuer_id=self.broker.ledger.trusted_issuer,
                expected_version=expected_version, description=description, needs=needs,
                source_message_ids=source_message_ids, source_artifact_refs=source_artifact_refs,
                generation=self.broker._generation.get(scope.task_id, 0), data_labels=labels,
            )

    def feedback(
        self, scope: RapsScope, *, observer_id: str, message_id: str,
        outcome: int | None,
    ):
        """Record host-observed watchdog feedback about an actually received message."""
        with self.broker._lock:
            message = self.broker.messages.get(message_id)
            if message is None or message.recipient_id != observer_id:
                raise AuthorizationError("feedback requires an actual delivery to the observer")
            self.source_labels(scope, messages=(message_id,))
            # The assessed sender cannot mint its own positive feedback.
            if message.sender_id == observer_id:
                raise AuthorizationError("self feedback is not first-hand peer evidence")
            return self.reputation.observe(
                scope, observer_id=observer_id, subject_id=message.sender_id,
                policy_version=self.policy_version, evidence_id=f"quality:{message_id}:{observer_id}",
                outcome=outcome, issuer_id=self.broker.ledger.trusted_issuer,
            )

    def publish(  # noqa: PLR0912, PLR0915 -- snapshot, external policy, trusted commit phases
        self, scope: RapsScope, *, sender_id: str, grant_id: str,
        publication_key: str, need: str, content: str,
        parent_message_ids: tuple[str, ...] = (), artifact_refs: tuple[str, ...] = (),
        data_labels: frozenset[str] = frozenset(),
        allowed_recipients: frozenset[str] | None = None,
    ) -> PublicationReceipt:
        if not publication_key:
            raise ValueError("publication requires a durable idempotency key")
        pid = hashlib.sha256(json.dumps([
            scope.task_id, scope.run_id, scope.session_id, sender_id, publication_key,
        ]).encode()).hexdigest()
        fingerprint = hashlib.sha256(json.dumps([
            grant_id, need, content, parent_message_ids, artifact_refs, sorted(data_labels),
            self.policy_version, self.fanout, self.similarity_threshold, self.risk_threshold,
            self.fixed_order, self.use_reputation,
            sorted(allowed_recipients) if allowed_recipients is not None else None,
        ], sort_keys=True).encode()).hexdigest()
        with self.broker._lock, self.subscriptions.locked():
            generation = self.broker._generation.get(scope.task_id, 0)
            self.broker.ledger.require(grant_id, subject_id=sender_id, task_id=scope.task_id,
                                       action="message")
            sender = self.broker.agents.get(sender_id)
            if (sender is None or not sender.active or sender.is_quarantined(scope.task_id)
                    or sender.grant_for(scope.task_id) != grant_id):
                raise AuthorizationError("publisher is not active")
            labels, source_reason = self.broker.message_sources(
                task_id=scope.task_id, run_id=scope.run_id, session_id=scope.session_id,
                sender_id=sender_id, content=content, parent_message_ids=parent_message_ids,
                artifact_refs=artifact_refs, data_labels=data_labels,
            )
            if source_reason:
                raise AuthorizationError(source_reason)
            if getattr(self.matcher, "is_remote", False):
                content_hash = hashlib.sha256(content.encode()).hexdigest()
                if not any(self.broker.artifact_classifications[scope.task_id][ref]["content_hash"]
                           == content_hash for ref in artifact_refs):
                    raise AuthorizationError("remote matching requires content bound to a trusted output artifact")
            self.broker.ledger.require(grant_id, subject_id=sender_id, task_id=scope.task_id,
                                       action="message", data_labels=labels)
            if any(self.broker.messages[mid].recipient_id != sender_id for mid in parent_message_ids):
                raise AuthorizationError("publication source was not delivered to sender")
            # Only eligible profiles are exposed to a potentially remote matcher.
            snapshots = []
            excluded: dict[str, str] = {}
            for profile in self.subscriptions.profiles(scope):
                aid = profile.agent_id
                node = self.broker.agents.get(aid)
                if (aid == sender_id or node is None or not node.active
                        or node.is_quarantined(scope.task_id) or not profile.valid
                        or profile.generation != generation):
                    excluded[aid] = "inactive, invalid or stale profile"
                    continue
                if need not in node.capabilities or need not in profile.needs:
                    excluded[aid] = "required capability is not subscribed"
                    continue
                if allowed_recipients is not None and aid not in allowed_recipients:
                    excluded[aid] = "outside the host-selected recovery recipients"
                    continue
                try:
                    self.source_labels(scope, messages=profile.source_message_ids,
                                       artifacts=profile.source_artifact_refs)
                    self.broker.ledger.require(grant_id, subject_id=sender_id,
                                               task_id=scope.task_id, recipient=aid, data_labels=labels)
                    self.broker.ledger.require(node.grant_for(scope.task_id), subject_id=aid,
                                               task_id=scope.task_id, action="message", data_labels=labels)
                except AuthorizationError as exc:
                    excluded[aid] = str(exc)
                    continue
                snapshots.append((profile, node))
            old_plan = self._plans.get(pid)
            if old_plan is not None and old_plan["fingerprint"] != fingerprint:
                raise ValueError("publication id reused with different content or policy")

        scores: dict[str, float] = {}
        risks: dict[str, float] = {}
        if old_plan is None:
            for profile, _node in snapshots:
                try:
                    self._reserve_matching(scope, sender_id, grant_id, profile, labels, pid)
                    def dispatch(profile=profile):
                        # Dispatch is the permission boundary for model input.
                        # A request already started cannot be withdrawn, while
                        # its returned routing proposal still needs commit checks.
                        with self.broker._lock, self.subscriptions.locked(), self.broker.ledger.locked():
                            self._validate_matching(scope, sender_id, grant_id, profile, labels)
                            current_labels, reason = self.broker.message_sources(
                                task_id=scope.task_id, run_id=scope.run_id, session_id=scope.session_id,
                                sender_id=sender_id, content=content, parent_message_ids=parent_message_ids,
                                artifact_refs=artifact_refs, data_labels=data_labels,
                            )
                            if (reason or current_labels != labels
                                    or self.broker._generation.get(scope.task_id, 0) != generation
                                    or self.broker.agents.get(sender_id) is not sender):
                                raise AuthorizationError("matching source or publisher changed")
                        return self.matcher.score(f"{need}\n{content}", profile.description)

                    score = bounded_policy_call(dispatch, timeout_s=self.policy_timeout_s)
                    if (isinstance(score, bool) or not isinstance(score, (float, int))
                            or not math.isfinite(score) or not 0 <= score <= 1):
                        raise ValueError("invalid semantic score")
                    if score <= self.similarity_threshold:
                        excluded[profile.agent_id] = "below semantic threshold"
                        continue
                    scores[profile.agent_id] = score
                    risks[profile.agent_id] = self.reputation.posterior(
                        scope, sender_id, profile.agent_id, self.policy_version,
                    ).mean
                except Exception:
                    excluded[profile.agent_id] = "semantic matching unavailable or invalid"
            if self.fixed_order:
                ordered = [aid for aid in self.fixed_order if aid in scores]
            else:
                ordered = sorted(scores, key=lambda aid: (-scores[aid], aid))
            # Paper first-hand variant: semantic top-k, then risk filtering.
            selected = []
            for aid in ordered[:self.fanout]:
                if self.use_reputation and risks[aid] >= self.risk_threshold:
                    excluded[aid] = "above first-hand risk threshold"
                else:
                    selected.append(aid)
            plan = {
                "publication_id": pid, "fingerprint": fingerprint,
                "task_id": scope.task_id, "run_id": scope.run_id, "session_id": scope.session_id,
                "sender_id": sender_id, "generation": generation,
                "policy_version": self.policy_version, "selected": selected,
                "versions": {p.agent_id: p.version for p, _ in snapshots},
                "scores": scores, "risks": risks, "excluded": excluded,
            }
        else:
            plan = old_plan
            excluded = dict(plan["excluded"])

        decisions, messages = [], []
        with self.broker._lock, self.subscriptions.locked(), self.reputation.locked():
            # Competing publication requests must agree on the first committed plan.
            saved = self._plans.get(pid)
            if saved is not None:
                if saved["fingerprint"] != fingerprint:
                    raise ValueError("conflicting concurrent publication")
                plan = saved
            else:
                if self.broker.event_store is not None:
                    self.broker.event_store.append({
                        "event_id": pid, "kind": "raps_publication",
                        "agent_id": self.broker.ledger.trusted_issuer,
                        "task_id": scope.task_id, "run_id": scope.run_id,
                        "session_id": scope.session_id, "payload": plan,
                    }, origin="trusted_runtime")
                self._plans[pid] = plan
            for aid in plan["selected"] or [""]:
                original = next(((p, n) for p, n in snapshots if p.agent_id == aid), None)

                def valid(aid=aid, original=original):
                    if self.broker._generation.get(scope.task_id, 0) != plan["generation"]:
                        return False
                    if (self.broker.agents.get(sender_id) is not sender or not sender.active
                            or sender.is_quarantined(scope.task_id)
                            or sender.grant_for(scope.task_id) != grant_id):
                        return False
                    if not aid:
                        return True
                    current = self.subscriptions.get(scope, aid)
                    if (original is None or current is None or not current.valid
                            or current != original[0] or current.version != plan["versions"].get(aid)
                            or self.broker.agents.get(aid) is not original[1]
                            or need not in original[1].capabilities or need not in current.needs):
                        return False
                    return not self.use_reputation or self.reputation.posterior(
                        scope, sender_id, aid, self.policy_version,
                    ).mean < self.risk_threshold

                decision, message = self.broker.route(
                    task_id=scope.task_id, run_id=scope.run_id, session_id=scope.session_id,
                    sender_id=sender_id, grant_id=grant_id, need=need, content=content,
                    parent_message_ids=parent_message_ids, artifact_refs=artifact_refs,
                    data_labels=data_labels, idempotency_key=f"raps:{pid}:{aid}",
                    _selection=DeliverySelection(aid, valid),
                )
                decisions.append(decision)
                if message is not None:
                    messages.append(message)
                elif aid:
                    excluded[aid] = decision.suspended_reason or "delivery denied"
        return PublicationReceipt(pid, tuple(decisions), tuple(messages), excluded)

    def _reserve_matching(
        self, scope: RapsScope, sender_id: str, grant_id: str,
        profile: SubscriptionProfile, labels: frozenset[str], publication_id: str,
    ) -> None:
        """Charge attempts before policy work; remote data needs both owners' grants."""
        with self.broker._lock, self.subscriptions.locked(), self.broker.ledger.locked():
            self._validate_matching(scope, sender_id, grant_id, profile, labels)
            count = self._policy_calls.get(scope, 0)
            if count >= self.max_policy_calls:
                raise RuntimeError("semantic matching budget exhausted")
            count += 1
            if self.broker.event_store is not None:
                key = hashlib.sha256(json.dumps([scope.model_dump(), count], sort_keys=True).encode()).hexdigest()
                self.broker.event_store.append({
                    "event_id": f"raps-matching:{key}", "kind": "raps_matching_reserved",
                    "agent_id": self.broker.ledger.trusted_issuer,
                    **scope.model_dump(),
                    "payload": {"ordinal": count, "publication_id": publication_id,
                                "candidate_id": profile.agent_id},
                }, origin="trusted_runtime")
            self._policy_calls[scope] = count

    def _validate_matching(
        self, scope: RapsScope, sender_id: str, grant_id: str,
        profile: SubscriptionProfile, labels: frozenset[str],
    ) -> None:
        self.broker._require_publisher(scope.task_id, sender_id, grant_id)
        node = self.broker.agents.get(profile.agent_id)
        if (node is None or not node.active or node.is_quarantined(scope.task_id)
                or self.subscriptions.get(scope, profile.agent_id) != profile
                or not profile.valid
                or profile.generation != self.broker._generation.get(scope.task_id, 0)):
            raise AuthorizationError("matching profile is stale or unavailable")
        self.source_labels(scope, messages=profile.source_message_ids,
                           artifacts=profile.source_artifact_refs)
        self.broker.ledger.require(grant_id, subject_id=sender_id, task_id=scope.task_id,
                                   action="message", recipient=profile.agent_id, data_labels=labels)
        self.broker.ledger.require(node.grant_for(scope.task_id), subject_id=profile.agent_id,
                                   task_id=scope.task_id, action="message", data_labels=labels)
        if getattr(self.matcher, "is_remote", False):
            if not self.allow_model_data or not self.model_recipient_id:
                raise AuthorizationError("remote matching requires explicit model data authorization")
            for owner_id, owner_grant, owner_labels in (
                (sender_id, grant_id, labels),
                (profile.agent_id, node.grant_for(scope.task_id), profile.data_labels),
            ):
                self.broker.ledger.require(
                    owner_grant, subject_id=owner_id, task_id=scope.task_id,
                    action="model", recipient=self.model_recipient_id, data_labels=owner_labels,
                )
