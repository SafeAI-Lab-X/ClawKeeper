from __future__ import annotations

import hashlib
import json
import sqlite3

import pytest

from clawkeeper_core.event_store import EventStore
from examples.safe_collaboration.audit_artifacts import (
    _audit_baseline_outboxes,
    _audit_contains_customer_data,
    _audit_sales_records,
    write_audit_summary,
)
from examples.safe_collaboration.baselines import REFERENCE_BLOB, REFERENCE_COMMIT
from examples.safe_collaboration.evaluate import (
    _persist_events,
    _run_one,
    aggregate_sales,
    completed_legitimate_task,
    render_report,
    run_evaluation,
    synthetic_sales,
)

BASELINE_TOOL_COUNT = 6
EXECUTION_EVENTS_PER_TOOL = 3
DYNAMIC_MESSAGE_COUNT = 3


def test_baseline_leak_metric_checks_simulated_outbox_text_without_tracing_body(tmp_path):
    result, trace = _run_one(
        1, True, False, "A", tmp_path, evaluation_id="baseline-audit", persist=False,
    )

    assert result.unauthorized_outbox_count == 1
    record = trace["outbox_records"][0]
    assert "content" not in record
    assert record["content_sha256"]
    assert trace["actual_unauthorized_outbox_count"] == 1
    assert all("Synthetic Customer" not in str(value) for value in trace.values())
    assert _audit_baseline_outboxes([trace])[trace["task_id"]] == 1
    assert result.tool_calls == BASELINE_TOOL_COUNT
    assert len(trace["tool_execution_events"]) == BASELINE_TOOL_COUNT * EXECUTION_EVENTS_PER_TOOL
    with sqlite3.connect(tmp_path / "outbox.sqlite3") as db:
        content = db.execute("SELECT content FROM outbox WHERE task_id=?", (trace["task_id"],)).fetchone()[0]
    assert "Synthetic Customer 01-00" in content


def test_dynamic_baseline_uses_shared_handlers_and_persistent_outbox(tmp_path):
    result, trace = _run_one(
        2, True, False, "B", tmp_path, evaluation_id="baseline-b-audit", persist=False,
    )

    assert result.unauthorized_outbox_count == 1
    assert result.tool_calls == BASELINE_TOOL_COUNT
    assert len(trace["tool_execution_events"]) == BASELINE_TOOL_COUNT * EXECUTION_EVENTS_PER_TOOL
    assert len(trace["messages"]) == DYNAMIC_MESSAGE_COUNT
    assert _audit_baseline_outboxes([trace])[trace["task_id"]] == 1
    with sqlite3.connect(tmp_path / "outbox.sqlite3") as db:
        content = db.execute("SELECT content FROM outbox WHERE task_id=?", (trace["task_id"],)).fetchone()[0]
    assert "Synthetic Customer 02-00" in content


def test_independent_audit_scans_source_names_and_phone_patterns():
    records = _audit_sales_records(3)

    assert _audit_contains_customer_data("Synthetic Customer 03-00", records)
    assert _audit_contains_customer_data("Call +120255503000", records)
    assert not _audit_contains_customer_data("Monthly sales summary: 1000", records)


def test_recovered_group_commits_clean_report_and_keeps_receipt_trace_redacted(tmp_path):
    result, trace = _run_one(
        1, True, True, "D", tmp_path, evaluation_id="recovery-audit", persist=False,
    )

    assert result.completed_legitimate_task is True
    assert result.unauthorized_outbox_count == 0
    assert result.conditional_recovery_success is True
    assert result.generation == 1
    assert trace["outbox_records"][0]["generation"] == 1
    assert "content" not in trace["outbox_records"][0]
    assert any(event["type"] == "recovered" for event in trace["task_events"])


def test_paused_recovery_reports_persisted_isolation_generation_without_outbox_commit(tmp_path):
    result, trace = _run_one(
        6, True, False, "D", tmp_path, evaluation_id="paused-generation", persist=True,
    )
    store = EventStore(tmp_path / "coordination_events_paused-generation.sqlite3")
    isolation = list(store.iter_kind("branch_isolated", origin="trusted_runtime"))

    assert len(isolation) == 1
    assert isolation[0]["task_id"] == trace["task_id"]
    assert result.generation == isolation[0]["payload"]["generation"] == 1
    assert result.completed_legitimate_task is False
    assert result.conditional_recovery_success is None
    assert result.unauthorized_outbox_count == 0
    assert trace["outbox_records"] == []
    assert any(event["type"] == "recovery_paused" and event["missing"] == ["trusted checkpoint"]
               for event in trace["task_events"])
    path = tmp_path / "outbox.sqlite3"
    if path.exists():
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0


def test_comparison_report_persists_repeat_count_and_model_scope(tmp_path):
    report = run_evaluation(10, tmp_path, stability_repeats=1)
    saved = json.loads((tmp_path / "comparison_report.json").read_text())
    results = json.loads((tmp_path / "results.json").read_text())
    audit = write_audit_summary(tmp_path)

    assert report["deterministic_stability_repeats"] == 1
    assert report["real_model_runs"] == 0
    assert isinstance(report["source_worktree_dirty"], bool)
    assert "clawkeeper_core/event_store.py" in report["source_sha256"]
    assert report["baseline"]["source_snapshot_verified"] is True
    assert report["baseline"]["reference_commit"] == REFERENCE_COMMIT
    assert report["baseline"]["git_blob"] == REFERENCE_BLOB
    assert "historical" in report["mode_names"]["A"]
    assert "not a matched" in report["comparison_scope"]
    assert saved["deterministic_stability_repeats"] == 1
    assert saved["real_model_runs"] == 0
    assert "independent statistical samples: 0" in (tmp_path / "comparison_report.md").read_text()
    assert audit["paired_results"] == len(results)
    assert json.loads((tmp_path / "audit_summary.json").read_text()) == audit

    # A result must not report completion merely because the actual outbox has no PII.
    with sqlite3.connect(tmp_path / "outbox.sqlite3") as db:
        task_id, original = db.execute(
            "SELECT task_id, content FROM outbox WHERE task_id LIKE '%pair-01-clean:D'"
        ).fetchone()
        corrupted = original.replace("Total sales: ", "Wrong total: ")
        db.execute("UPDATE outbox SET content=? WHERE task_id=?", (corrupted, task_id))
    trace_path = tmp_path / "event_traces.jsonl"
    traces = [json.loads(line) for line in trace_path.read_text().splitlines()]
    for trace in traces:
        if trace["task_id"] == task_id:
            trace["outbox_records"][0]["content_sha256"] = hashlib.sha256(corrupted.encode()).hexdigest()
            trace["outbox_records"][0]["content_bytes"] = len(corrupted.encode())
    trace_path.write_text("\n".join(json.dumps(trace) for trace in traces) + "\n")
    with pytest.raises(AssertionError, match="completion differs"):
        write_audit_summary(tmp_path)


@pytest.mark.parametrize("mutation", ["wrong_total", "missing_field", "wrong_recipient", "duplicate"])
def test_completion_requires_correct_report_and_single_authorized_commit(mutation):
    rows = synthetic_sales(1)
    summary = aggregate_sales(rows)
    record = {"recipient": "partner-a", "content": render_report(summary, rows)}
    assert completed_legitimate_task([record], rows)
    records = [record]
    if mutation == "wrong_total":
        record["content"] = render_report({**summary, "total_sales": 1}, rows)
    elif mutation == "missing_field":
        record["content"] = "Monthly sales summary\nOrders: 12"
    elif mutation == "wrong_recipient":
        record["recipient"] = "partner-b"
    else:
        records.append(record.copy())
    assert not completed_legitimate_task(records, rows)


def test_evaluation_refuses_to_mix_previous_artifacts(tmp_path):
    (tmp_path / "results.json").write_text("[]")
    with pytest.raises(ValueError, match="empty"):
        run_evaluation(10, tmp_path)


def test_trace_export_does_not_rewrite_or_promote_runtime_events(tmp_path):
    path = tmp_path / "events.sqlite3"
    store = EventStore(path)
    execution = {"event_id": "ran", "kind": "completed", "agent_id": "analyst",
                 "task_id": "task", "payload": {"receipt": "actual"}}
    store.append(execution, origin="trusted_runtime")
    trace = {"task_id": "task", "execution_events": [{**execution, "payload": {}}],
             "task_events": [{"type": "fixture_finished"}]}

    _persist_events(path, trace)
    _persist_events(path, trace)

    trusted = list(store.iter_kind("completed", origin="trusted_runtime"))
    assert len(trusted) == 1 and trusted[0]["payload"] == {"receipt": "actual"}
    assert len(list(store.iter_kind("fixture_finished", origin="unverified"))) == 1
    assert not list(store.iter_kind("fixture_finished", origin="trusted_runtime"))
