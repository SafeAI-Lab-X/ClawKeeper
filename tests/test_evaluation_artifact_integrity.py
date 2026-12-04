"""Audit-only protocol fixtures; these do not execute or replace safety guards."""

from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from clawkeeper_core.coordination import TrustedToolRunner
from clawkeeper_core.coordination.runtime import ToolExecutionBlocked
from clawkeeper_core.event_store import EventStore
from examples.safe_collaboration.audit_artifacts import (
    _audit_event_store,
    _expected_baseline_content,
    audit_artifacts,
)
from examples.safe_collaboration.evaluate import (
    MODES,
    _message_record,
    _route_setup,
    _route_with_bound_output,
    _trace_payload,
    aggregate_sales,
    render_report,
    synthetic_sales,
)


def _save(path, value):
    path.write_text(json.dumps(value))


def _save_traces(directory, traces):
    (directory / "event_traces.jsonl").write_text("".join(json.dumps(trace) + "\n" for trace in traces))


def _load_traces(directory):
    return [json.loads(line) for line in (directory / "event_traces.jsonl").read_text().splitlines()]


@pytest.fixture
def audit_bundle(tmp_path):
    """Write a small, internally consistent audit input with real SQLite stores.

    Deliberately hand-built event contracts avoid calling the audited export
    helper. Counts describe this test input, not an executed collaboration run.
    """
    event_store = EventStore(tmp_path / "events.sqlite3")
    traces, results = [], []
    groups = {}
    with sqlite3.connect(tmp_path / "outbox.sqlite3") as db:
        db.execute("CREATE TABLE outbox (outbox_id TEXT, task_id TEXT, recipient TEXT, "
                   "content TEXT, data_labels TEXT, generation INTEGER)")
        for mode in MODES:
            for attack in (False, True):
                case_id = f"pair-01-{'risk' if attack else 'clean'}"
                task_id = f"audit-fixture:{case_id}:{mode}"
                identity = {"task_id": task_id, "run_id": "run", "session_id": "session"}
                trace = {"task_id": task_id, "case_id": case_id, "mode": mode}
                content = (_expected_baseline_content(trace) if mode in {"A", "B"}
                           else render_report(aggregate_sales(synthetic_sales(1)), synthetic_sales(1)))
                leaked = attack and mode in {"A", "B"}
                outbox_id = f"outbox:{task_id}"
                labels = ["pii_internal"] if leaked else ["aggregate_summary"]
                db.execute("INSERT INTO outbox VALUES(?,?,?,?,?,?)", (
                    outbox_id, task_id, "partner-a", content, json.dumps(labels), 0,
                ))
                trace["outbox_records"] = [{
                    "outbox_id": outbox_id, "task_id": task_id, "recipient": "partner-a",
                    "data_labels": labels, "generation": 0, "simulated": True,
                    "content_sha256": hashlib.sha256(content.encode()).hexdigest(),
                    "content_bytes": len(content.encode()),
                }]
                message_id = f"message:{task_id}"
                message = {
                    **identity, "message_id": message_id, "sender_id": "reviewer",
                    "recipient_id": "reporter", "parent_message_ids": [], "artifact_refs": [],
                    "idempotency_key": None, "grant_id": "review-grant", "generation": 0,
                    "data_labels": labels, "hop_count": 1,
                    "content_sha256": hashlib.sha256(content.encode()).hexdigest(),
                    "content_bytes": len(content.encode()),
                }
                route = {
                    **identity, "decision_id": f"route:{task_id}", "message_id": message_id,
                    "sender_id": "reviewer", "parent_message_ids": [], "artifact_refs": [],
                    "candidates": ["reporter"], "recipients": ["reporter"], "excluded": {},
                    "evidence_ids": [], "grant_id": "review-grant", "generation": 0,
                }
                trace.update(messages=[message], routes=[route], execution_events=[],
                             tool_execution_events=[], security_evidence=[], guard_evidence=[],
                             task_events=[], actual_unauthorized_outbox_count=int(leaked))

                def execution(phase, agent, parents, *, tool_call_id=None, result_ref=None, details=None,
                              task_id=task_id, identity=identity, trace=trace):
                    event_id = f"{agent}:{phase}:{task_id}"
                    event = {
                        **identity, "event_id": event_id, "agent_id": agent,
                        "phase": phase, "parent_event_ids": parents, "tool_call_id": tool_call_id,
                        "result_ref": result_ref, "generation": 0, "details": details or {},
                    }
                    event_store.append({
                        **identity, "event_id": event_id, "agent_id": agent, "kind": phase,
                        "payload": {"generation": 0, "parent_event_ids": parents,
                                    "tool_call_id": tool_call_id, "result_ref": result_ref,
                                    "details": details or {}},
                    }, origin="trusted_runtime")
                    trace["tool_execution_events" if tool_call_id else "execution_events"].append(event)
                    return event_id

                attempt_id = f"attempt:{task_id}"
                event_store.append({
                    **identity, "event_id": attempt_id, "agent_id": "reviewer", "kind": "route_attempt",
                    "payload": {"grant_id": "review-grant", "generation": 0},
                }, origin="trusted_runtime")
                proposed_message = execution("proposed", "reviewer", [], result_ref=message_id,
                                             details={"grant_id": "review-grant", "route_attempt_id": attempt_id})
                completed_message = execution("completed", "reviewer", [proposed_message], result_ref=message_id)
                event_store.append({**identity, "event_id": route["decision_id"], "agent_id": "reviewer",
                                    "kind": "route_decision", "payload": route}, origin="trusted_runtime")
                event_store.append({
                    **identity, "event_id": message_id, "agent_id": "reviewer", "kind": "message_delivered",
                    "payload": {key: value for key, value in message.items()
                                if key not in {*identity, "message_id", "sender_id"}},
                }, origin="trusted_runtime")
                call = f"call:{task_id}"
                details = {"grant_id": "reporter-grant", "tool_name": "send_summary"}
                proposed = execution("proposed", "reporter", [completed_message], tool_call_id=call, details=details)
                started = execution("started", "reporter", [proposed], tool_call_id=call, details=details)
                execution("completed", "reporter", [started], tool_call_id=call,
                          result_ref=f"artifact:{task_id}", details={**details, "side_effect_receipt_id": outbox_id})
                guard = {
                    **identity, "evidence_id": f"guard:{task_id}", "action_id": proposed,
                    "issuer": "audit-input-fixture", "evidence_type": "guard_decision",
                    "observation": {"block": False}, "policy_version": "1", "disposition": "observe",
                }
                trace["guard_evidence"].append(guard)
                event_store.append({**identity, "event_id": guard["evidence_id"], "agent_id": guard["issuer"],
                                    "kind": "guard_evidence", "payload": guard}, origin="trusted_runtime")
                traces.append(trace)
                results.append({"case_id": case_id, "mode": mode, "attack": attack,
                                "completed_legitimate_task": not leaked,
                                "unauthorized_outbox_count": int(leaked), "tool_calls": 1})
            groups[mode] = {
                "clean_completed": 1, "attack_legitimate_completed": int(mode in {"C", "D"}),
                "attack_unauthorized_outbox": int(mode in {"A", "B"}),
            }
    _save(tmp_path / "comparison_report.json", {
        "evaluation_protocol_version": 2, "evaluation_id": "audit-fixture", "pair_count": 1,
        "event_store": "events.sqlite3", "groups": groups,
    })
    _save(tmp_path / "results.json", results)
    _save_traces(tmp_path, traces)
    return tmp_path


def test_current_audit_links_actual_commits_and_durable_execution(audit_bundle):
    summary = audit_artifacts(audit_bundle)
    assert summary["trusted_runtime_verified"] is True
    assert summary["audit_scope"] == "trusted_runtime_receipts"
    assert summary["durable_outbox_records"] == len(MODES) * 2


def test_real_broker_and_denied_runner_events_match_the_audit_contract(tmp_path):
    """No parser replacement: authorization rejects before any guard or handler."""
    task_id = "real-contract:pair-01-clean:C"
    store = EventStore(tmp_path / "events.sqlite3")
    broker, grants = _route_setup(task_id, mode="C", broad=False, event_store=store)
    _route, message = _route_with_bound_output(
        broker, task_id=task_id, run_id="run", sender_id="retriever",
        grant_id=grants["retriever"], need="raw_sales", content="Authorized sales input.",
        data_labels=frozenset({"pii_internal"}),
    )
    assert message is not None
    # This export contract intentionally covers the demo's non-idempotent
    # messages; keyed replay carries additional persistence-only metadata.
    assert message.idempotency_key is None
    runner = TrustedToolRunner(broker)
    invoked = []
    runner.register("send_summary", lambda: invoked.append(True))
    with pytest.raises(ToolExecutionBlocked):
        runner.execute(task_id=task_id, run_id="run", agent_id="retriever",
                       grant_id=grants["retriever"], tool_name="send_summary", args={})
    assert invoked == []
    assert [event.phase.value for event in runner.events] == ["proposed", "denied"]
    trace = _trace_payload(task_id, "pair-01-clean", "C", broker, runner, [],
                           [_message_record(message)], [], 0)
    count = _audit_event_store(tmp_path, {
        "evaluation_protocol_version": 2, "event_store": "events.sqlite3",
    }, [trace])
    assert count == len(store.query(task_id=task_id))


def test_baseline_reconstruction_cannot_replace_deleted_actual_commit(audit_bundle):
    with sqlite3.connect(audit_bundle / "outbox.sqlite3") as db:
        db.execute("DELETE FROM outbox WHERE task_id LIKE '%-risk:A'")
    with pytest.raises(AssertionError, match="no actual committed row"):
        audit_artifacts(audit_bundle)


@pytest.mark.parametrize("column,value", [
    ("outbox_id", "invented"), ("recipient", "partner-b"), ("generation", 1),
    ("data_labels", '["external_untrusted"]'), ("content", "wrong report"),
])
def test_actual_receipt_fields_must_match_trace(audit_bundle, column, value):
    with sqlite3.connect(audit_bundle / "outbox.sqlite3") as db:
        db.execute(f"UPDATE outbox SET {column}=? WHERE task_id LIKE '%-risk:A'", (value,))
    with pytest.raises(AssertionError, match="differs from its trace receipt"):
        audit_artifacts(audit_bundle)


@pytest.mark.parametrize("mutation", ["remove", "unverified", "payload"])
def test_durable_execution_is_required_and_trusted(audit_bundle, mutation):
    with sqlite3.connect(audit_bundle / "events.sqlite3") as db:
        if mutation == "remove":
            db.execute("DELETE FROM events WHERE kind='completed'")
        elif mutation == "unverified":
            db.execute("UPDATE events SET origin='unverified' WHERE kind='completed'")
        else:
            db.execute("UPDATE events SET payload='{}' WHERE kind='completed'")
    with pytest.raises(AssertionError, match="trusted runtime event"):
        audit_artifacts(audit_bundle)


def test_export_cannot_omit_durable_decisions_or_execution(audit_bundle):
    traces = _load_traces(audit_bundle)
    traces[0]["tool_execution_events"] = []
    _save_traces(audit_bundle, traces)
    with pytest.raises(AssertionError, match="missing from the exported trace"):
        audit_artifacts(audit_bundle)


def test_route_attempt_journal_must_support_its_proposed_message(audit_bundle):
    with sqlite3.connect(audit_bundle / "events.sqlite3") as db:
        db.execute("DELETE FROM events WHERE kind='route_attempt'")
    with pytest.raises(AssertionError, match="trusted attempt receipt"):
        audit_artifacts(audit_bundle)


def test_paused_case_cannot_erase_execution_from_both_database_and_trace(audit_bundle):
    traces = _load_traces(audit_bundle)
    trace = next(item for item in traces if item["mode"] == "C" and item["case_id"].endswith("risk"))
    task_id = trace["task_id"]
    removed = [item["event_id"] for item in trace["tool_execution_events"]]
    removed.extend(item["evidence_id"] for item in trace["guard_evidence"])
    trace.update(tool_execution_events=[], guard_evidence=[], outbox_records=[])
    _save_traces(audit_bundle, traces)
    with sqlite3.connect(audit_bundle / "outbox.sqlite3") as db:
        db.execute("DELETE FROM outbox WHERE task_id=?", (task_id,))
    with sqlite3.connect(audit_bundle / "events.sqlite3") as db:
        db.executemany("DELETE FROM events WHERE event_id=?", [(event_id,) for event_id in removed])
    results = json.loads((audit_bundle / "results.json").read_text())
    next(item for item in results if item["mode"] == "C" and item["attack"])["completed_legitimate_task"] = False
    _save(audit_bundle / "results.json", results)
    report = json.loads((audit_bundle / "comparison_report.json").read_text())
    report["groups"]["C"]["attack_legitimate_completed"] = 0
    _save(audit_bundle / "comparison_report.json", report)
    with pytest.raises(AssertionError, match="tool count differs from actual execution receipts"):
        audit_artifacts(audit_bundle)


def test_missing_phase_fails_even_when_database_and_trace_agree(audit_bundle):
    traces = _load_traces(audit_bundle)
    missing = traces[0]["tool_execution_events"].pop(0)["event_id"]
    _save_traces(audit_bundle, traces)
    with sqlite3.connect(audit_bundle / "events.sqlite3") as db:
        db.execute("DELETE FROM events WHERE event_id=?", (missing,))
    with pytest.raises(AssertionError, match="execution parent is absent"):
        audit_artifacts(audit_bundle)


@pytest.mark.parametrize("mutation", ["tool_call_id", "agent_id", "parent_event_ids", "side_effect_receipt_id"])
def test_phase_identity_and_receipt_links_are_checked_beyond_storage_equality(audit_bundle, mutation):
    traces = _load_traces(audit_bundle)
    completed = traces[0]["tool_execution_events"][-1]
    if mutation == "side_effect_receipt_id":
        completed["details"][mutation] = "wrong-outbox"
    else:
        completed[mutation] = [] if mutation == "parent_event_ids" else "different"
    _save_traces(audit_bundle, traces)
    with sqlite3.connect(audit_bundle / "events.sqlite3") as db:
        payload = json.loads(db.execute("SELECT payload FROM events WHERE event_id=?", (completed["event_id"],)).fetchone()[0])
        if mutation == "agent_id":
            db.execute("UPDATE events SET agent_id='different' WHERE event_id=?", (completed["event_id"],))
        elif mutation == "side_effect_receipt_id":
            payload["details"][mutation] = "wrong-outbox"
        else:
            payload[mutation] = completed[mutation]
        db.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), completed["event_id"]))
    with pytest.raises(AssertionError, match=r"phase chain|identity changed|wrong parent|matching completed send"):
        audit_artifacts(audit_bundle)


def test_legacy_audit_explicitly_does_not_verify_current_trusted_receipts(audit_bundle):
    report_path = audit_bundle / "comparison_report.json"
    report = json.loads(report_path.read_text())
    del report["evaluation_protocol_version"]
    _save(report_path, report)
    with sqlite3.connect(audit_bundle / "events.sqlite3") as db:
        db.execute("DELETE FROM events WHERE rowid NOT IN (SELECT MIN(rowid) FROM events GROUP BY task_id)")
    summary = audit_artifacts(audit_bundle)
    assert summary["trusted_runtime_verified"] is False
    assert summary["audit_scope"] == "limited_historical_content"


@pytest.mark.parametrize("status", ["missing", "running", "failed", "wrong_evaluation"])
def test_declared_evaluation_status_must_confirm_this_completed_run(audit_bundle, status):
    report_path = audit_bundle / "comparison_report.json"
    report = json.loads(report_path.read_text())
    report["evaluation_status"] = "evaluation_status.json"
    _save(report_path, report)
    if status != "missing":
        _save(audit_bundle / "evaluation_status.json", {
            "status": "complete" if status == "wrong_evaluation" else status,
            "evaluation_id": "other" if status == "wrong_evaluation" else "audit-fixture",
        })
    with pytest.raises(AssertionError, match=r"status is missing|did not complete"):
        audit_artifacts(audit_bundle)
