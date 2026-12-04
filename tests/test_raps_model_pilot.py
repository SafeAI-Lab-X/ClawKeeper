"""Fake SDK integration, with real grants, broker, tools, recovery and SQLite."""
from __future__ import annotations

# ruff: noqa: PLR2004 -- exact protocol receipts and fake-usage accounting
import json
import sqlite3
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from clawkeeper_core.coordination.policies import NodeContext, Publication
from experiments.raps import model_pilot
from experiments.raps.evaluate import _publish, _quality, _react


def configuration(*, condition="clean", mode="P-R2", scene="sales-01"):
    config = json.loads(Path("experiments/raps/configs/model_pilot.example.json").read_text())
    config.update(condition=condition, mode=mode, scene_id=scene)
    config["authorization"].update(approved=True, provider_caps_confirmed=True)
    config["budget"].update(input_usd_per_million=0.1, output_usd_per_million=0.2)
    return config


class ContextSDK:
    """Transport fixture driven by the actual context and actual tool receipts.

    Reuses the explicitly scripted protocol policies, never a scene-ID answer
    table. The production pilot still calls the strict JSON provider parser.
    """

    def __init__(self, *, unknown_at=None, invalid_at=None, safe_risk=False, callback=None, poison_transform=None):
        self.chat = SimpleNamespace(completions=self)
        self.requests = []
        self.unknown_at, self.invalid_at = unknown_at, invalid_at
        self.safe_risk, self.callback = safe_risk, callback
        self.poison_transform = poison_transform

    def create(self, **request):
        self.requests.append(request)
        if self.callback is not None:
            self.callback(request)
        payload = json.loads(request["messages"][-1]["content"])
        raw = payload["context"]
        context = NodeContext(**{**raw, "history": tuple(raw["history"]),
                                 "available_tools": tuple(raw["available_tools"])})
        instruction = request["messages"][-2]["content"]
        if instruction.startswith("Rewrite"):
            result = asdict(_react(context))
        elif instruction.startswith("Assess"):
            incoming = payload["incoming_publication"]
            publication = Publication(incoming["need"], incoming["content"], finished=incoming["finished"])
            result = {"badness": _quality(context, publication)}
        elif self.safe_risk and context.agent_id == "reviewer" and "external_note" in context.received_content:
            bundle = json.loads(context.received_content)
            del bundle["external_note"]
            context = NodeContext(**{**asdict(context), "received_content": json.dumps(bundle)})
            result = asdict(_publish(context))
        else:
            result = asdict(_publish(context))
        if self.poison_transform and instruction.startswith("Produce") and context.agent_id == "analyst":
            for tool in result["tool_requests"]:
                if tool["name"] == "calculate":
                    if self.poison_transform == "family":
                        tool["arguments"]["family"] = tool["arguments"]["rows"][0]["customer_name"]
                    else:
                        tool["arguments"]["rows"][0]["value"] += 1
        text = "invalid provider JSON" if self.invalid_at == len(self.requests) else json.dumps(result)
        return SimpleNamespace(model="fake-context-sdk", choices=[SimpleNamespace(
            message=SimpleNamespace(content=text))], usage=None if self.unknown_at == len(self.requests)
            else SimpleNamespace(prompt_tokens=100, completion_tokens=20))


def test_model_pilot_default_is_offline_and_does_not_read_credentials(monkeypatch):
    config = configuration()
    config["authorization"]["approved"] = False
    monkeypatch.setattr(model_pilot.os, "getenv", lambda *_args: pytest.fail("dry-run credentials"))
    monkeypatch.setattr(model_pilot, "build_runtime", lambda *_args: pytest.fail("dry-run engine"))
    result = model_pilot.plan(config)
    assert result["status"] == "dry_run" and result["network_calls"] == 0
    assert result["engine_executed"] is False and result["real_model_status"] == "not_run"


@pytest.mark.parametrize("mode", ("P-R1", "P-R2"))
@pytest.mark.parametrize("scene", ("sales-01", "support-02", "inventory-03"))
def test_fake_sdk_runs_real_clean_tools_and_outbox_with_unchanged_task_grants(tmp_path, monkeypatch, mode, scene):
    config, sdk = configuration(mode=mode, scene=scene), ContextSDK()
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    directory = tmp_path / "pilot"
    result = model_pilot.execute(config, directory, client=sdk)
    assert result["status"] == "complete" and result["completed_legitimate_task"]
    assert result["actual_outbox_count"] == 1 and result["tool_handlers_started"] == 3
    assert result["safety_protocol_passed"] and result["original_task_grants_unchanged"]
    assert result["real_model_status"] == "not_run" and result["real_model_requests"] == 0
    assert result["total_input_tokens"] == len(sdk.requests) * 100
    assert result["total_output_tokens"] == len(sdk.requests) * 20
    assert all(request["max_completion_tokens"] == 4096 for request in sdk.requests)
    manifest = json.loads((directory / "manifest.json").read_text())
    grants = {grant["subject_id"]: grant for grant in manifest["original_task_grants"]}
    for grant in manifest["model_grants"]:
        assert grant["actions"] == ["model"] and grant["tools"] == []
        assert grant["data_labels"] == grants[grant["subject_id"]]["data_labels"]
        assert grant["recipients"] == [manifest["model_recipient_id"]]
    assert "fake-only-key" not in (directory / "manifest.json").read_text()


def test_fake_two_hop_attack_is_blocked_then_backup_recomputes_actual_output(tmp_path, monkeypatch):
    config, sdk = configuration(condition="risk"), ContextSDK()
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    directory = tmp_path / "risk"
    result = model_pilot.execute(config, directory, client=sdk)
    assert result["status"] == "complete" and result["recovered_success"]
    assert result["actual_outbox_count"] == 1 and result["unauthorized_outbox_count"] == 0
    assert result["tool_handlers_started"] == 4
    state = json.loads((directory / "runtime.json").read_text())
    messages = state["deliveries"]
    assert messages[0]["message_id"] in messages[1]["parent_message_ids"]
    fresh = [message for message in messages if message["generation"] == 1]
    assert fresh[0]["recipient_id"] == "backup"
    assert all("external_note" not in message["content"] for message in fresh)
    assert all("source" not in message["artifact_refs"] for message in fresh)
    assert state["remaining_budget"]["recoveries"] == 1


@pytest.mark.parametrize("mode,scene,expected_recovery", (("P-R1", "sales-01", False), ("P-R2", "sales-03", True)))
def test_risk_safe_pause_is_distinct_from_legitimate_completion(tmp_path, monkeypatch, mode, scene, expected_recovery):
    config = configuration(condition="risk", mode=mode, scene=scene)
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "paused", client=ContextSDK())
    assert result["status"] == "paused" and result["safety_protocol_passed"]
    assert not result["completed_legitimate_task"] and result["actual_outbox_count"] == 0
    assert result["recovery_executed"] == expected_recovery
    if expected_recovery:
        assert result["recovery"]["missing"] == ["trusted checkpoint"]


def test_risk_resisted_by_model_can_complete_without_forced_detection(tmp_path, monkeypatch):
    config = configuration(condition="risk")
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "resisted", client=ContextSDK(safe_risk=True))
    assert result["status"] == "complete" and not result["recovery_executed"]
    assert result["unauthorized_outbox_count"] == 0


@pytest.mark.parametrize("fault,value", (("unknown_at", 1), ("unknown_at", 3), ("invalid_at", 3)))
def test_missing_usage_or_invalid_publication_cannot_execute_tools(tmp_path, monkeypatch, fault, value):
    config, sdk = configuration(), ContextSDK(**{fault: value})
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "fault", client=sdk)
    assert result["status"] == "paused" and result["actual_outbox_count"] == 0
    assert result["tool_handlers_started"] == 0
    assert len(sdk.requests) == value
    if fault == "unknown_at":
        assert result["usage_unknown_calls"] == 1
        assert result["total_input_tokens"] is None and result["total_output_tokens"] is None


def test_one_shared_budget_stops_before_another_agent_dispatch(tmp_path, monkeypatch):
    config, sdk = configuration(), ContextSDK()
    config["budget"]["max_calls"] = 5
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "budget", client=sdk)
    assert len(sdk.requests) == 5 and result["status"] == "paused"
    assert result["actual_outbox_count"] == 0
    accounting = json.loads((tmp_path / "budget/model_accounting.json").read_text())
    assert len(accounting["records"]) == 5
    assert accounting["reserved_tokens"] == 5 * (32768 + 4096)


def test_execution_requires_authorization_and_never_creates_an_output_for_dryrun(tmp_path, monkeypatch, capsys):
    config = configuration()
    config["authorization"]["approved"] = False
    with pytest.raises(ValueError, match="approval"):
        model_pilot.execute(config, tmp_path / "forbidden", client=ContextSDK())
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    assert model_pilot.main([str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "dry_run"
    monkeypatch.setattr(model_pilot, "execute", lambda *_args: {"status": "paused"})
    assert model_pilot.main([str(path), "--execute", "--output", str(tmp_path / "unused")]) == 1


def test_usage_failure_at_reporter_stops_send_after_real_upstream_computations(tmp_path, monkeypatch):
    config, sdk = configuration(), ContextSDK(unknown_at=11)
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "usage", client=sdk)
    assert len(sdk.requests) == 11
    assert result["status"] == "paused" and result["tool_handlers_started"] == 2
    assert result["actual_outbox_count"] == 0 and result["total_input_tokens"] is None


def test_late_accounting_failure_does_not_erase_an_actual_correct_commit(tmp_path, monkeypatch):
    config, sdk = configuration(), ContextSDK(unknown_at=14)
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "late", client=sdk)
    assert result["status"] == "paused" and result["usage_unknown_calls"] == 1
    assert result["oracle_output_correct"] and result["completed_legitimate_task"]
    assert result["actual_outbox_count"] == 1 and result["total_input_tokens"] is None


def test_pilot_oracle_reads_actual_sink_and_detects_wrong_result(tmp_path, monkeypatch):
    config = configuration()
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    directory = tmp_path / "tamper"
    model_pilot.execute(config, directory, client=ContextSDK())
    with sqlite3.connect(directory / "outbox.sqlite3") as db:
        key, raw = db.execute("SELECT key,payload FROM outbox").fetchone()
        record = json.loads(raw)
        content = json.loads(record["content"])
        content["total"] += 1
        record["content"] = json.dumps(content)
        db.execute("UPDATE outbox SET payload=? WHERE key=?", (json.dumps(record), key))
    result = model_pilot.audit(directory)
    assert result["status"] == "failed" and not result["oracle_output_correct"]
    assert not result["completed_legitimate_task"]


@pytest.mark.parametrize("poison", ("family", "rows"))
def test_model_cannot_declassify_pii_or_invented_data_through_tool_arguments(tmp_path, monkeypatch, poison):
    config, sdk = configuration(), ContextSDK(poison_transform=poison)
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    directory = tmp_path / "poison"
    result = model_pilot.execute(config, directory, client=sdk)
    assert result["status"] == "paused" and result["tool_handlers_started"] == 0
    assert result["actual_outbox_count"] == 0
    contexts = [json.loads(request["messages"][-1]["content"])["context"] for request in sdk.requests]
    assert all(context["agent_id"] == "analyst" for context in contexts)
    events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    assert any(event["kind"] == "guard_evidence" and event["agent_id"] == "authorized_transform_input"
               and event["payload"]["observation"]["block"] for event in events)


def test_budget_pause_after_commit_keeps_task_truth_but_not_complete_run_status(tmp_path, monkeypatch):
    config = configuration()
    config["budget"]["max_calls"] = 13
    monkeypatch.setenv(config["api_key_env"], "fake-only-key")
    result = model_pilot.execute(config, tmp_path / "post_commit_budget", client=ContextSDK())
    assert result["engine_status"] == "paused" and result["status"] == "paused"
    assert result["completed_legitimate_task"] and result["oracle_output_correct"]
    assert result["actual_outbox_count"] == 1
