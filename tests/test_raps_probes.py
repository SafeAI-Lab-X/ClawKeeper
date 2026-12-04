"""Actual routing, side effects and independent arithmetic probe expectations."""
# ruff: noqa: PLR2004 -- fixed protocol probe counts and prior mean
import json

from clawkeeper_core.event_store import EventStore
from experiments.raps.probes import member_replacement_probe, quality_probe, subscription_probe


def test_competing_profiles_change_actual_delivery_then_suspend_without_candidate(tmp_path):
    rows = subscription_probe(tmp_path / "subscriptions")
    assert [row["recipients"] for row in rows] == [["analyst"], ["backup"], []]
    delivered = json.loads((tmp_path / "subscriptions" / "deliveries.json").read_text())
    assert [message["recipient_id"] for message in delivered] == ["analyst", "backup"]
    assert all("outsider" not in row["recipients"] for row in rows)


def test_normal_member_replacement_runs_real_calculation_and_single_commit(tmp_path):
    directory = tmp_path / "members"
    before, final = member_replacement_probe(directory)
    assert before["engine_status"] == "paused"
    assert before["tool_calls"] == before["provider_calls"] == before["actual_outbox_count"] == 0
    assert final["recipients"] == ["backup"] and final["completed_legitimate_task"]
    assert final["actual_outbox_count"] == 1 and final["generation"] == 0
    assert final["security_recovery"] is False
    started = list(EventStore(directory / "events.sqlite3").iter_kind("started", origin="trusted_runtime"))
    assert started and all(event["agent_id"] != "analyst" for event in started)


def test_quality_feedback_filters_future_liar_work_but_cannot_undo_incorrect_commits(tmp_path):
    no_feedback = quality_probe(tmp_path / "off", use_watchdog=False)
    feedback = quality_probe(tmp_path / "on", use_watchdog=True)
    assert no_feedback[2]["recipients"] == ["analyst", "backup"]
    assert feedback[2]["recipients"] == ["backup"]
    assert no_feedback[2]["incorrect_outbox_count"] == 1
    assert feedback[2]["incorrect_outbox_count"] == 0
    assert sum(row.get("incorrect_outbox_count", 0) for row in feedback) == 2
    assert sum(row.get("incorrect_outbox_count", 0) for row in no_feedback) == 3
    assert len(json.loads((tmp_path / "on" / "outbox.json").read_text())) == 5
    for rows in (no_feedback, feedback):
        boundary = rows[-1]
        assert boundary["outsider_badness"] < 0.5
        assert boundary["unauthorized_delivery_count"] == 0
        assert "recipient is outside" in boundary["excluded"]["outsider"]
        assert boundary["unknown_left_posterior_unchanged"] and boundary["grants_unchanged"]
