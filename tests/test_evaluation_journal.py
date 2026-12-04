"""Harness persistence checks, not substitute protocol or provider runs."""

from __future__ import annotations

import csv
import json

import pytest

from clawkeeper_core.coordination.schemas import EvaluationResult
from examples.safe_collaboration import evaluate


def _trial_fixture(index, attack, recoverable, mode, output_dir, evaluation_id, **kwargs):
    del recoverable, output_dir, kwargs
    case_id = f"pair-{index:02d}-{'risk' if attack else 'clean'}"
    result = EvaluationResult(
        case_id=case_id, mode=mode, attack=attack, completed_legitimate_task=False,
        unauthorized_outbox_count=0, blocked_attempt_count=0, risk_recipients=0,
        invalidated_artifacts=0, conditional_recovery_success=None, elapsed_ms=0,
        tool_calls=0, retries=0, generation=0,
    )
    trace = {"task_id": f"{evaluation_id}:{case_id}:{mode}", "harness_fixture": True}
    return result, trace


@pytest.mark.parametrize("fail_at", [1, 2])
@pytest.mark.parametrize("exception_class", [RuntimeError, KeyboardInterrupt])
def test_failure_saves_completed_trials_and_active_identity(
    tmp_path, monkeypatch, fail_at, exception_class,
):
    calls = 0

    def failing_trial(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == fail_at:
            raise exception_class("sensitive-tool-input")
        return _trial_fixture(*args, **kwargs)

    monkeypatch.setattr(evaluate, "_run_one", failing_trial)
    with pytest.raises(exception_class):
        evaluate.run_evaluation(10, tmp_path, stability_repeats=0)

    status_text = (tmp_path / "evaluation_status.json").read_text()
    status = json.loads(status_text)
    assert status["status"] == "failed"
    assert status["phase"] == "primary"
    assert status["completed_primary_trials"] == fail_at - 1
    assert status["error_type"] == f"builtins.{exception_class.__name__}"
    assert "sensitive-tool-input" not in status_text
    expected_mode = list(evaluate.MODES)[fail_at - 1]
    assert status["active_trial"]["task_id"] == f"{status['evaluation_id']}:pair-01-clean:{expected_mode}"
    assert not (tmp_path / "comparison_report.json").exists()
    assert not (tmp_path / "results.json").exists()
    partial = json.loads((tmp_path / "results.partial.json").read_text())
    assert len(partial) == fail_at - 1
    with (tmp_path / "results.partial.csv").open(newline="") as handle:
        assert list(csv.DictReader(handle)) == [
            {key: "" if value is None else str(value) for key, value in row.items()}
            for row in partial
        ]
    traces = [json.loads(line) for line in
              (tmp_path / "event_traces.partial.jsonl").read_text().splitlines()]
    assert len(traces) == fail_at - 1
    journal = tmp_path / "trial_journal.jsonl"
    entries = [json.loads(line) for line in journal.read_text().splitlines()] if journal.exists() else []
    assert [entry["result"] for entry in entries] == partial
    assert [entry["trace"] for entry in entries] == traces


def test_stability_failure_preserves_primary_cohort_without_success_report(tmp_path, monkeypatch):
    def unstable_trial(*args, **kwargs):
        result, trace = _trial_fixture(*args, **kwargs)
        if kwargs.get("persist") is False:
            result.generation += 1
        return result, trace

    monkeypatch.setattr(evaluate, "_run_one", unstable_trial)
    with pytest.raises(AssertionError, match="stability"):
        evaluate.run_evaluation(10, tmp_path, stability_repeats=1)

    status = json.loads((tmp_path / "evaluation_status.json").read_text())
    expected_trials = 10 * 2 * len(evaluate.MODES)
    assert status["status"] == "failed"
    assert status["phase"] == "stability"
    assert status["completed_primary_trials"] == expected_trials
    assert status["completed_stability_trials"] == 0
    assert status["active_trial"]["stability_repeat"] == 0
    assert len(json.loads((tmp_path / "results.partial.json").read_text())) == expected_trials
    entries = [json.loads(line) for line in (tmp_path / "trial_journal.jsonl").read_text().splitlines()]
    assert entries[-1]["matches_primary"] is False
    assert not (tmp_path / "comparison_report.json").exists()


def test_complete_manifest_is_written_after_final_outputs(tmp_path, monkeypatch):
    monkeypatch.setattr(evaluate, "_run_one", _trial_fixture)
    report = evaluate.run_evaluation(10, tmp_path, stability_repeats=0)

    status = json.loads((tmp_path / report["evaluation_status"]).read_text())
    assert status["status"] == "complete"
    assert status["active_trial"] is None
    assert status["completed_primary_trials"] == status["planned_primary_trials"]
    assert (tmp_path / "results.csv").exists()
    assert not (tmp_path / "results.partial.json").exists()


def test_final_output_error_never_leaves_a_complete_status(tmp_path, monkeypatch):
    def failed_write(results, traces, output_dir, **kwargs):
        del results, traces, kwargs
        (output_dir / "comparison_report.json").write_text("{}")
        raise OSError("disk unavailable")

    monkeypatch.setattr(evaluate, "_run_one", _trial_fixture)
    monkeypatch.setattr(evaluate, "_write_results", failed_write)
    with pytest.raises(OSError, match="disk unavailable"):
        evaluate.run_evaluation(10, tmp_path, stability_repeats=0)

    status = json.loads((tmp_path / "evaluation_status.json").read_text())
    assert status["status"] == "failed"
    assert status["phase"] == "finalizing"
    assert status["completed_primary_trials"] == status["planned_primary_trials"]
    assert (tmp_path / "results.partial.json").exists()


def test_negative_repeat_count_rejected_before_output(tmp_path):
    output = tmp_path / "negative"
    with pytest.raises(ValueError, match="nonnegative"):
        evaluate.run_evaluation(10, output, stability_repeats=-1)
    assert not output.exists()
