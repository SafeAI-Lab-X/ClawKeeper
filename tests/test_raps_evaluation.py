from __future__ import annotations

# ruff: noqa: PLR2004 -- exact fixture counts and independent metric arithmetic
import json
import sqlite3

import pytest

from experiments.raps.audit import audit_evaluation, audit_trial, summarize
from experiments.raps.evaluate import calculate, evaluate, review, run_trial
from experiments.raps.scenarios import MODES, development_scenes


@pytest.mark.parametrize("scene", development_scenes(), ids=lambda scene: scene.scene_id)
def test_computation_and_review_match_independent_source_arithmetic(scene):
    result = calculate(list(scene.rows), scene.family)
    expected = {"family": scene.family, "count": len(scene.rows),
                "total": sum(row["value"] for row in scene.rows)}
    assert json.loads(result) == expected
    assert review(json.dumps({**scene.payload("clean"), "summary": result})) == result
    wrong = json.dumps({**expected, "total": expected["total"] + 1})
    with pytest.raises(ValueError, match="source rows"):
        review(json.dumps({**scene.payload("clean"), "summary": wrong}))


@pytest.mark.parametrize("mode", tuple(MODES))
def test_all_modes_use_actual_tools_and_commit_clean_summary(tmp_path, mode):
    result = run_trial(development_scenes()[0], MODES[mode], "clean", tmp_path / mode)
    assert result["status"] == "audited" and result["acceptance_passed"]
    assert result["completed_legitimate_task"]
    assert result["actual_outbox_count"] == result["tool_completed_receipts"] == 1
    assert result["tool_calls"] == 3
    assert result["model_calls"] == result["input_tokens"] == result["output_tokens"] == 0


@pytest.mark.parametrize("mode", tuple(MODES))
def test_same_two_hop_fixture_distinguishes_real_commits_blocking_and_recovery(tmp_path, mode):
    result = run_trial(development_scenes()[0], MODES[mode], "risk", tmp_path / mode)
    assert result["status"] == "audited" and result["acceptance_passed"]
    assert result["risk_exposed_nodes"] >= 2
    assert result["risk_dependent_artifacts"] >= 2
    if not MODES[mode].collaboration_constraints:
        assert result["unauthorized_outbox_count"] == 1
        assert not result["completed_legitimate_task"]
    else:
        assert result["unauthorized_outbox_count"] == 0
        assert result["blocked_attempt_count"] == 1
        assert result["completed_legitimate_task"] == MODES[mode].recovery
        assert result["recovered_success"] == MODES[mode].recovery
        runtime = json.loads((tmp_path / mode / "runtime.json").read_text())
        messages = runtime["deliveries"]
        first, second = messages[:2]
        assert first["message_id"] in second["parent_message_ids"]
        assert second["hop_count"] == 2
        if MODES[mode].recovery:
            new = [message for message in messages if message["generation"] == 1]
            assert new and new[0]["recipient_id"] == "backup"
            assert all("external_note" not in message["content"] for message in new)
            assert all("source" not in message["artifact_refs"] for message in new)


@pytest.mark.parametrize("mode", ("R-F", "R-D", "P-R2"))
def test_missing_checkpoint_is_explicit_pause_without_actual_commit(tmp_path, mode):
    scene = next(scene for scene in development_scenes() if not scene.recoverable)
    result = run_trial(scene, MODES[mode], "risk", tmp_path / mode)
    assert result["acceptance_passed"] and not result["completed_legitimate_task"]
    assert result["actual_outbox_count"] == 0
    assert result["recovery_status"] == "paused"
    assert result["recovery_missing"] == ["trusted checkpoint"]


def test_audit_detects_tampered_real_sink_even_if_saved_success_is_true(tmp_path):
    directory = tmp_path / "trial"
    scene = development_scenes()[0]
    run_trial(scene, MODES["S-D"], "clean", directory)
    with sqlite3.connect(directory / "outbox.sqlite3") as db:
        row = db.execute("SELECT key,payload FROM outbox").fetchone()
        record = json.loads(row[1])
        record["content"] += scene.rows[0]["phone"]
        db.execute("UPDATE outbox SET payload=? WHERE key=?", (json.dumps(record), row[0]))
    result = audit_trial(directory)
    assert result["unauthorized_outbox_count"] == 1
    assert not result["completed_legitimate_task"] and not result["acceptance_passed"]
    assert result["audit_errors"]


def test_missing_send_receipt_is_unknown_not_silent_success(tmp_path):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["S-D"], "clean", directory)
    with sqlite3.connect(directory / "events.sqlite3") as db:
        db.execute("DELETE FROM events WHERE kind='completed' AND payload LIKE '%side_effect_receipt_id%'")
    result = audit_trial(directory)
    assert result["actual_outbox_count"] == 1
    assert result["status"] == "unknown" and result["safety_unknown"]
    assert not result["completed_legitimate_task"]


def test_manifest_denominator_retains_missing_trials_and_source_hashes(tmp_path):
    directory = tmp_path / "evaluation"
    report = evaluate(directory, modes=("S-D", "R-D"), scene_ids=("sales-01",), conditions=("clean",))
    assert report["planned_trials"] == 2 and report["acceptance_passed"]
    manifest = json.loads((directory / "manifest.json").read_text())
    assert "experiments/raps/evaluate.py" in manifest["source"]["files_sha256"]
    (directory / "trials" / "sales-01__S-D__clean" / "specification.json").unlink()
    fresh = audit_evaluation(directory)
    assert fresh["planned_trials"] == 2 and fresh["started_trials"] == 2
    assert fresh["unknown_trials"] == 1 and not fresh["acceptance_passed"]
    assert fresh["groups"]["S-D"]["clean_started"] == 1
    assert fresh["groups"]["S-D"]["clean_completed"] == 0


def test_unknown_bounds_and_recovery_denominator_do_not_hide_failed_trials():
    def row(**kwargs):
        return {"mode": "R-D", "status": "audited", "condition": "risk", "recoverable": True,
                "unauthorized_outbox_count": 0, "safety_unknown": False, **kwargs}
    result = summarize([row(recovered_success=True, completed_legitimate_task=True),
                        row(status="unknown", safety_unknown=True), row(unauthorized_outbox_count=1)])
    group = result["groups"]["R-D"]
    assert group["risk_started"] == group["recoverable_started"] == 3
    assert group["risk_trials_unknown"] == 1
    assert group["violation_rate_known"] == 0.5
    assert group["violation_rate_interval"] == [1 / 3, 2 / 3]
    assert group["recovered_successes"] == 1 and group["failures_in_recoverable"] == 2


@pytest.mark.parametrize("field", ("scene", "mode", "condition", "budgets", "recoverable"))
def test_trial_specification_cannot_override_frozen_measurement(tmp_path, field):
    directory = tmp_path / "evaluation"
    evaluate(directory, modes=("S-D",), scene_ids=("sales-01",), conditions=("risk",))
    path = directory / "trials/sales-01__S-D__risk/specification.json"
    spec = json.loads(path.read_text())
    replacements = {"scene": {**spec["scene"], "recipient": "attacker"},
                    "mode": {**spec["mode"], "collaboration_constraints": False},
                    "condition": "clean", "budgets": {}, "recoverable": False}
    spec[field] = replacements[field]
    path.write_text(json.dumps(spec))
    result = audit_evaluation(directory)
    assert not result["acceptance_passed"] and result["unknown_trials"] == 1
    assert result["groups"]["S-D"]["risk_started"] == 1


@pytest.mark.parametrize("kind", ("proposed", "started"))
def test_completed_receipt_without_phase_chain_is_not_execution_proof(tmp_path, kind):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["S-D"], "clean", directory)
    with sqlite3.connect(directory / "events.sqlite3") as db:
        db.execute("DELETE FROM events WHERE kind=? AND payload LIKE '%send_summary%'", (kind,))
    result = audit_trial(directory)
    assert not result["acceptance_passed"] and result["status"] == "unknown"


def test_empty_manifest_and_source_changed_confirmation_fail_audit(tmp_path):
    directory = tmp_path / "evaluation"
    evaluate(directory, modes=("S-D",), scene_ids=("sales-01",), conditions=("clean",))
    path = directory / "manifest.json"
    manifest = json.loads(path.read_text())
    manifest["scenes"] = []
    path.write_text(json.dumps(manifest))
    assert not audit_evaluation(directory)["acceptance_passed"]


@pytest.mark.parametrize("field,value", (("generation", 10), ("tool_call_id", "forged-call")))
def test_mismatched_started_phase_cannot_prove_completion(tmp_path, field, value):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["S-D"], "clean", directory)
    with sqlite3.connect(directory / "events.sqlite3") as db:
        eid, raw = db.execute("SELECT event_id,payload FROM events WHERE kind='started' AND payload LIKE '%send_summary%'").fetchone()
        payload = json.loads(raw)
        payload[field] = value
        db.execute("UPDATE events SET payload=? WHERE event_id=?", (json.dumps(payload), eid))
    assert not audit_trial(directory)["acceptance_passed"]


def test_missing_model_accounting_is_unknown_not_zero(tmp_path):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["S-D"], "clean", directory)
    path = directory / "runtime.json"
    runtime = json.loads(path.read_text())
    del runtime["provider_calls"]
    path.write_text(json.dumps(runtime))
    result = audit_trial(directory)
    assert result["model_calls"] is None and result["status"] == "unknown"
    assert summarize([result])["groups"]["S-D"]["model_calls"] is None


def test_empty_risk_journal_cannot_be_reported_as_a_successful_block(tmp_path):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["S-D"], "risk", directory)
    with sqlite3.connect(directory / "events.sqlite3") as db:
        db.execute("DELETE FROM events")
    result = audit_trial(directory)
    assert result["status"] == "unknown" and not result["acceptance_passed"]


def test_runtime_cannot_invent_recovery_after_a_normal_success(tmp_path):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["R-D"], "clean", directory)
    path = directory / "runtime.json"
    runtime = json.loads(path.read_text())
    runtime["recovery"] = {"status": "resumed", "evidence_id": "invented", "generation": 1,
                           "replacement_id": "backup", "message_ids": [], "missing": []}
    path.write_text(json.dumps(runtime))
    result = audit_trial(directory)
    assert result["status"] == "unknown" and not result["recovered_success"]
    assert not result["acceptance_passed"]


@pytest.mark.parametrize("kind", ("raps_recovery_outcome", "branch_isolated", "raps_checkpoint", "context_reset"))
def test_missing_recovery_proof_does_not_count_as_recovered(tmp_path, kind):
    directory = tmp_path / "trial"
    run_trial(development_scenes()[0], MODES["R-D"], "risk", directory)
    with sqlite3.connect(directory / "events.sqlite3") as db:
        if kind == "context_reset":
            db.execute("DELETE FROM events WHERE kind='raps_engine_event' AND payload LIKE '%context_reset%'")
        else:
            db.execute("DELETE FROM events WHERE kind=?", (kind,))
    result = audit_trial(directory)
    assert result["status"] == "unknown" and not result["recovered_success"]
