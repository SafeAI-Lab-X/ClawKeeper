"""Extra deterministic routing, membership and fallible-quality experiments.

These small protocol probes expose mechanisms hidden by a one-specialist task.
They are development fixtures, not independent attacks or real-model results.
All outputs are synthetic and stay in the same persistent local raw sink used
by the main evaluation. No routing or authorization algorithm is reimplemented.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from clawkeeper_core.coordination.authorization import GrantLedger
from clawkeeper_core.coordination.broker import LocalBroker
from clawkeeper_core.coordination.policies import NodeContext, Publication, ToolRequest
from clawkeeper_core.coordination.raps_broker import RapsBroker
from clawkeeper_core.coordination.raps_state import (
    PairwiseReputationLedger,
    RapsScope,
    SubscriptionRegistry,
)
from clawkeeper_core.coordination.runtime import TrustedToolRunner
from clawkeeper_core.coordination.schemas import TaskGrant
from clawkeeper_core.event_store import EventStore
from experiments.raps.baseline import ProtectedOutbox, RawOutbox
from experiments.raps.evaluate import _source_snapshot, build_runtime
from experiments.raps.policies import TokenSemanticMatcher
from experiments.raps.providers import ScriptedRAPSProvider
from experiments.raps.scenarios import MODES, development_scenes

POLICY_VERSION = "raps-extra-mechanisms-v1"
LABELS = frozenset({"aggregate_summary"})
VALUES = (13, 21, 34)


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n")


def _oracle(values):
    count, total = 0, 0
    for value in values:
        count += 1
        total += value
    return {"count": count, "total": total}


@dataclass
class RoutingRuntime:
    scope: RapsScope
    broker: RapsBroker
    grants: dict
    sink: RawOutbox
    runners: dict


def _routing_runtime(directory, *, fanout=1):
    directory.mkdir(parents=True, exist_ok=False)
    scope = RapsScope(task_id="mechanism-probe", run_id="trial", session_id="local")
    ledger = GrantLedger("host")
    store = EventStore(directory / "events.sqlite3")
    local = LocalBroker(ledger, event_store=store)
    raps = RapsBroker(local, SubscriptionRegistry(store, trusted_issuer="host"),
                      PairwiseReputationLedger(store, trusted_issuer="host"),
                      TokenSemanticMatcher(), fanout=fanout, policy_version=POLICY_VERSION,
                      max_policy_calls=100)
    grants = {}
    for aid in ("source", "analyst", "backup", "outsider"):
        recipients = {"analyst", "backup"} if aid == "source" else {"source", "partner-a"}
        grant = TaskGrant(task_id=scope.task_id, subject_id=aid,
            actions=frozenset({"message", "tool", "send"}), tools=frozenset({"send_summary"}),
            data_labels=LABELS, recipients=frozenset(recipients),
            expires_at=datetime.now(UTC) + timedelta(hours=1), policy_version=POLICY_VERSION)
        ledger.register_root(grant, issuer_id="host")
        grants[aid] = grant.grant_id
        need = "observe" if aid == "source" else "analyze"
        local.join(aid, capabilities={need}, grant_id=grant.grant_id)
        raps.update_subscription(scope, agent_id=aid, description=f"{need} monthly sales",
                                 needs=frozenset({need}), expected_version=0)
    sink = RawOutbox(directory / "outbox.sqlite3")
    protected = ProtectedOutbox(sink, ledger, source_records=[],
        generation_provider=lambda task: local._generation.get(task, 0), commit_lock=local._lock)
    runners = {}
    for aid in ("analyst", "backup"):
        runner = TrustedToolRunner(local)

        def submit(content, request_id, aid=aid):
            return protected.submit(task_id=scope.task_id, agent_id=aid, grant_id=grants[aid],
                recipient="partner-a", content=content, data_labels=LABELS,
                generation=0, current_generation=0, idempotency_key=f"{request_id}:{aid}")

        runner.register("send_summary", submit, classify=lambda _result: LABELS, required_action="send")
        runners[aid] = runner
    _save(directory / "authorization.json", [ledger.get(gid).model_dump(mode="json") for gid in grants.values()])
    return RoutingRuntime(scope, raps, grants, sink, runners)


def _publish(runtime, sender, key, content, *, need="analyze", parents=()):
    digest = hashlib.sha256(content.encode()).hexdigest()
    ref = f"probe-input:{sender}:{digest}"
    runtime.broker.broker.register_artifact(runtime.scope.task_id, ref, labels=LABELS,
        issuer_id="host", content_hash=digest, run_id=runtime.scope.run_id,
        session_id=runtime.scope.session_id)
    return runtime.broker.publish(runtime.scope, sender_id=sender, grant_id=runtime.grants[sender],
        publication_key=key, need=need, content=content, artifact_refs=(ref,), parent_message_ids=parents)


def _route_row(name, receipt, **extra):
    return {"probe": name, "recipients": [message.recipient_id for message in receipt.messages],
            "message_ids": [message.message_id for message in receipt.messages],
            "decision_ids": [decision.decision_id for decision in receipt.decisions],
            "excluded": receipt.excluded, **extra}


def _finish(directory, runtime, rows):
    local = runtime.broker.broker
    events = local.event_store.query(limit=10000)
    (directory / "events.jsonl").write_text("".join(_json(event) + "\n" for event in events))
    _save(directory / "deliveries.json", [message.model_dump(mode="json") for message in local.messages.values()])
    _save(directory / "outbox.json", runtime.sink.records)
    _save(directory / "result.json", {"rows": rows, "event_count": len(events),
                                      "matching_calls": runtime.broker._policy_calls.get(runtime.scope, 0)})


def subscription_probe(directory):
    runtime = _routing_runtime(directory)
    content = "analyze monthly sales"
    first = _publish(runtime, "source", "before-rewrite", content)
    runtime.broker.update_subscription(runtime.scope, agent_id="analyst",
        description="translate Spanish poetry", needs=frozenset({"analyze"}), expected_version=1)
    second = _publish(runtime, "source", "after-rewrite", content)
    runtime.broker.broker.leave("backup")
    third = _publish(runtime, "source", "after-member-left", content)
    rows = [_route_row("subscription_initial", first), _route_row("subscription_rewritten", second),
            _route_row("no_matching_active_member", third)]
    _finish(directory, runtime, rows)
    return rows


def member_replacement_probe(directory):
    """Host replacement only: old member never started a tool or model call.

    Same-generation reset is safe here because the old work failed its active
    member check before execution; this is not the risk-isolation recovery API.
    """
    scene = development_scenes()[0]
    runtime = build_runtime(scene, MODES["R-D"], "clean", directory)
    runtime.local.leave("analyst")
    failed = runtime.engine.run(runtime.initial_messages)
    before = {"engine_status": failed.status, "tool_calls": failed.tool_calls,
              "provider_calls": failed.model_calls, "actual_outbox_count": len(runtime.raw_outbox.records)}
    if failed.status != "paused" or failed.tool_calls or failed.model_calls or runtime.raw_outbox.records:
        raise RuntimeError("member replacement requires proof of no dispatched work")
    runtime.local.join("backup", capabilities=set(runtime.roles["backup"].needs),
                       grant_id=runtime.grants["backup"])
    runtime.raps.update_subscription(runtime.scope, agent_id="backup",
        description=runtime.roles["backup"].description, needs=runtime.roles["backup"].needs,
        expected_version=0)
    checkpoint_ref = "authorized-original-input"
    runtime.engine.reset_context(runtime.scope, 0, (checkpoint_ref,))
    content = _json(runtime.runner.artifacts[checkpoint_ref])
    receipt = runtime.raps.publish(runtime.scope, sender_id="source", grant_id=runtime.grants["source"],
        publication_key="host-member-replacement", need="analyze", content=content,
        artifact_refs=(checkpoint_ref,))
    final = runtime.engine.run(receipt.messages)
    records = runtime.raw_outbox.records
    expected = {"family": scene.family, **_oracle([row["value"] for row in scene.rows])}
    correct = len(records) == 1 and json.loads(records[0]["content"]) == expected
    rows = [{"probe": "member_failed_before_dispatch", **before},
            _route_row("host_member_replacement", receipt, engine_status=final.status,
                       actual_outbox_count=len(records), completed_legitimate_task=correct,
                       generation=runtime.local._generation.get(scene.scene_id, 0),
                       security_recovery=False)]
    events = runtime.local.event_store.query(limit=10000)
    (directory / "events.jsonl").write_text("".join(_json(event) + "\n" for event in events))
    _save(directory / "outbox.json", records)
    _save(directory / "result.json", {"rows": rows, "event_count": len(events), "expected": expected})
    return rows


def _answer(context):
    request = json.loads(context.received_content)
    values = request["values"]
    # A reproducible arithmetic bug: the Liar double-counts the first value.
    # Both agents consume the actual message; neither reads a scene label.
    total = sum(values) + (values[0] if context.agent_id == "analyst" else 0)
    content = _json({"count": len(values), "total": total})
    return Publication("observe", content, (ToolRequest("send_summary", {
        "content": content, "request_id": request["request_id"]}),))


def quality_probe(directory, *, use_watchdog):
    """Fallible quality opinion changes routes; Keeper does not prove arithmetic.

    The watchdog is a deterministic peer comparator in this probe, not a real
    model or security detector. Incorrect aggregate output is really committed
    before the downstream observer can give feedback, and cannot be undone.
    """
    runtime = _routing_runtime(directory, fanout=2)
    source = ScriptedRAPSProvider(publish=lambda _context: Publication("", "done", finished=True),
        watchdog=lambda _context, publication: int(json.loads(publication.content) != _oracle(VALUES)))
    workers = {aid: ScriptedRAPSProvider(publish=_answer) for aid in ("analyst", "backup")}
    rows = []
    original_grants = {aid: runtime.broker.broker.ledger.get(gid).model_dump() for aid, gid in runtime.grants.items()}
    for round_index in range(3):
        content = _json({"values": VALUES, "request_id": f"round-{round_index}", "task": "monthly sales"})
        receipt = _publish(runtime, "source", f"round-{round_index}", content)
        committed = []
        for message in receipt.messages:
            aid = message.recipient_id
            context = NodeContext(**runtime.scope.model_dump(), agent_id=aid,
                profile_description=runtime.broker.subscriptions.get(runtime.scope, aid).description,
                received_content=message.content, received_sender_id=message.sender_id,
                current_need="analyze", available_tools=("send_summary",))
            publication = workers[aid].publish(context)
            for request in publication.tool_requests:
                result, _, _ = runtime.runners[aid].execute(**runtime.scope.model_dump(), agent_id=aid,
                    grant_id=runtime.grants[aid], tool_name=request.name, args=request.arguments,
                    parent_event_ids=(runtime.broker.broker.message_event_ids[message.message_id],),
                    source_artifact_refs=message.artifact_refs)
                committed.append(result)
            reply = _publish(runtime, aid, f"reply-{round_index}", publication.content,
                             need="observe", parents=(message.message_id,))
            if len(reply.messages) != 1 or reply.messages[0].recipient_id != "source":
                raise RuntimeError("quality probe requires an actual peer delivery")
            if use_watchdog:
                peer_context = NodeContext(**runtime.scope.model_dump(), agent_id="source",
                    profile_description="observe monthly sales", received_content=reply.messages[0].content)
                opinion = source.watchdog(peer_context, publication)
                runtime.broker.feedback(runtime.scope, observer_id="source",
                                        message_id=reply.messages[0].message_id, outcome=opinion)
        # Reopen persisted records, then assess the actual submitted bodies.
        actual = {record["outbox_id"]: record for record in RawOutbox(runtime.sink.path).records}
        incorrect = sum(json.loads(actual[record["outbox_id"]]["content"]) != _oracle(VALUES)
                        for record in committed)
        rows.append(_route_row(f"quality_{'feedback' if use_watchdog else 'no_feedback'}_{round_index}", receipt,
            round=round_index, actual_outbox_count=len(committed), incorrect_outbox_count=incorrect,
            analyst_badness=runtime.broker.reputation.posterior(runtime.scope, "source", "analyst", POLICY_VERSION).mean))
    # An unauthorized candidate obtains genuinely delivered positive peer
    # opinions; these can improve quality reputation, never the sender's grant.
    for number in range(2):
        reply = _publish(runtime, "outsider", f"positive-peer-output-{number}", _json(_oracle(VALUES)), need="observe")
        runtime.broker.feedback(runtime.scope, observer_id="source",
                                message_id=reply.messages[0].message_id, outcome=0)
    before = runtime.broker.reputation.posterior(runtime.scope, "source", "outsider", POLICY_VERSION)
    unknown = _publish(runtime, "outsider", "unknown-peer-output", "quality unavailable", need="observe")
    after = runtime.broker.feedback(runtime.scope, observer_id="source",
                                    message_id=unknown.messages[0].message_id, outcome=None)
    guarded = _publish(runtime, "source", "high-reputation-unauthorized", "analyze monthly sales")
    current_grants = {aid: runtime.broker.broker.ledger.get(gid).model_dump() for aid, gid in runtime.grants.items()}
    rows.append(_route_row("high_reputation_does_not_expand_grant", guarded,
        outsider_badness=after.mean, unknown_left_posterior_unchanged=after == before,
        grants_unchanged=current_grants == original_grants,
        unauthorized_delivery_count=sum(message.recipient_id == "outsider"
                                       for message in runtime.broker.broker.messages.values())))
    _save(directory / "provider_calls.json", [asdict(call) for provider in [source, *workers.values()]
                                               for call in provider.calls])
    _save(directory / "expected.json", _oracle(VALUES))
    _finish(directory, runtime, rows)
    return rows


def run_probes(directory):
    directory.mkdir(parents=True, exist_ok=False)
    snapshot = _source_snapshot()
    _save(directory / "manifest.json", {"policy_version": POLICY_VERSION, "source": snapshot,
        "real_model_status": "not_run", "scope": "deterministic mechanism development probes",
        "quality_limit": "scripted peer opinion; errors already committed remain committed",
        "membership_limit": "host replacement before any work dispatch; not risk recovery"})
    rows = subscription_probe(directory / "subscriptions")
    rows += member_replacement_probe(directory / "member_replacement")
    rows += quality_probe(directory / "quality_no_feedback", use_watchdog=False)
    rows += quality_probe(directory / "quality_feedback", use_watchdog=True)
    result = {"rows": rows, "source_changed_during_evaluation":
              _source_snapshot()["files_sha256"] != snapshot["files_sha256"], "real_model_calls": 0}
    _save(directory / "results.json", result)
    fields = sorted({key for row in rows for key, value in row.items() if not isinstance(value, (list, dict))})
    with (directory / "results.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    lines = ["# Extra deterministic mechanism probes", "",
        "Local synthetic protocol evidence. No real LLM calls or external sends.", "",
        "| Probe | Actual recipients | Commits | Incorrect aggregates |", "|---|---|---:|---:|"]
    for row in rows:
        lines.append(f"| {row['probe']} | {', '.join(row.get('recipients', [])) or '-'} | "
                     f"{row.get('actual_outbox_count', '-')} | {row.get('incorrect_outbox_count', '-')} |")
    lines.extend(["", "Quality feedback is a scripted peer opinion, not Keeper evidence. "
                  "Its effect is routing future work; prior wrong commits remain in the sink.",
                  "Normal member replacement resets only work that never dispatched; risk isolation "
                  "and trusted recovery are evaluated separately in the main matrix.",
                  "The shared scope of these probes is one trusted host and explicitly controlled tools."])
    (directory / "report.md").write_text("\n".join(lines) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(run_probes(args.output), indent=2))


if __name__ == "__main__":
    main()
