"""Offline fake-transport contracts for the opt-in provider probe."""
from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from clawkeeper_core.coordination.authorization import AuthorizationError, GrantLedger
from clawkeeper_core.coordination.policies import NodeContext, ProviderProtocolError
from clawkeeper_core.coordination.schemas import TaskGrant
from examples.safe_collaboration.providers import ProviderResponse
from experiments.raps import live
from experiments.raps.providers import OpenAICompatibleRAPSProvider

TOKEN_CAP = 1024
FAKE_INPUT_TOKENS = 100
FAKE_OUTPUT_TOKENS = 20
PROBE_ROLES = 3


def _config():
    config = json.loads(Path("experiments/raps/configs/live.example.json").read_text())
    config["authorization"].update(approved=True, provider_caps_confirmed=True)
    config["budget"].update(input_usd_per_million=1.0, output_usd_per_million=2.0)
    return config


class _Transport:
    def __init__(self, *, unknown_at=None, excessive_at=None):
        self.chat = SimpleNamespace(completions=self)
        self.requests = []
        self.unknown_at, self.excessive_at = unknown_at, excessive_at

    def create(self, **request):
        self.requests.append(request)
        index = len(self.requests)
        outputs = [dict(description="analyze synthetic aggregate"), dict(badness=None),
                   dict(need="", content="Proposed report only", tool_requests=[], finished=True)]
        return SimpleNamespace(model="fake-model", choices=[SimpleNamespace(message=SimpleNamespace(
            content=json.dumps(outputs[index - 1])))], usage=None if self.unknown_at == index else
            SimpleNamespace(prompt_tokens=FAKE_INPUT_TOKENS,
                            completion_tokens=TOKEN_CAP + 1 if self.excessive_at == index else FAKE_OUTPUT_TOKENS))


def test_default_plan_never_reads_credentials_or_creates_a_client(monkeypatch):
    config = _config()
    config["authorization"]["approved"] = False
    monkeypatch.setattr(live.os, "getenv", lambda *_args: pytest.fail("dry-run read credentials"))
    monkeypatch.setattr(live, "_BoundedChatProvider", lambda **_kwargs: pytest.fail("dry-run constructed client"))
    result = live.plan(config)
    assert result["network_calls"] == 0 and result["real_model_status"] == "not_run"
    assert result["engine_executed"] is False and result["recovery_executed"] is False


@pytest.mark.parametrize("change", ["endpoint", "approval", "caps", "budget"])
def test_execution_requires_exact_endpoint_approval_and_explicit_budget(change):
    config = _config()
    if change == "endpoint":
        config["authorization"]["endpoint"] = "https://different.example/v1"
    elif change == "approval":
        config["authorization"]["approved"] = False
    elif change == "caps":
        config["authorization"]["provider_caps_confirmed"] = False
    else:
        del config["budget"]["max_calls"]
    with pytest.raises(ValueError):
        live.validate_config(config, execute=True)


def test_fake_probe_caps_requests_accounts_usage_and_never_runs_tools(tmp_path, monkeypatch):
    config, transport = _config(), _Transport()
    monkeypatch.setenv(config["api_key_env"], "fake-key")
    result = live.execute(config, tmp_path / "probe", client=transport)
    assert result["status"] == "probe_complete"
    assert result["real_model_status"] == "not_run" and result["real_model_requests"] == 0
    assert len(transport.requests) == PROBE_ROLES
    assert all(request["max_completion_tokens"] == TOKEN_CAP for request in transport.requests)
    assert all(request["timeout"] == config["budget"]["timeout_seconds"] for request in transport.requests)
    assert result["tool_handlers_started"] == 0 and result["engine_executed"] is False
    manifest = json.loads((tmp_path / "probe/manifest.json").read_text())
    assert manifest["model_grant"]["actions"] == ["model"]
    assert manifest["model_grant"]["tools"] == []
    accounting = json.loads((tmp_path / "probe/model_accounting.json").read_text())
    assert accounting["known_input_tokens"] == PROBE_ROLES * FAKE_INPUT_TOKENS
    assert accounting["known_output_tokens"] == PROBE_ROLES * FAKE_OUTPUT_TOKENS
    assert accounting["known_cost_usd"] == "0.00042"
    assert not (tmp_path / "probe/outbox.sqlite3").exists()
    assert "fake-key" not in (tmp_path / "probe/manifest.json").read_text()


@pytest.mark.parametrize("unknown_at", [1, 2])
def test_missing_usage_freezes_shared_budget_without_reporting_zero(tmp_path, monkeypatch, unknown_at):
    config, transport = _config(), _Transport(unknown_at=unknown_at)
    monkeypatch.setenv(config["api_key_env"], "fake-key")
    result = live.execute(config, tmp_path / "unknown", client=transport)
    assert result["status"] == "paused" and result["usage_unknown_calls"] == 1
    assert len(transport.requests) == unknown_at
    accounting = json.loads((tmp_path / "unknown/model_accounting.json").read_text())
    assert accounting["records"][-1]["input_tokens"] is None
    assert accounting["records"][-1]["known_cost_usd"] is None
    assert accounting["records"][-1]["reserved_tokens"] > 0


def test_call_budget_and_provider_excess_stop_before_another_request(tmp_path, monkeypatch):
    config = _config()
    monkeypatch.setenv(config["api_key_env"], "fake-key")
    for label, cap, excessive in (("calls", 1, None), ("excess", 3, 1)):
        config["budget"]["max_calls"] = cap
        transport = _Transport(excessive_at=excessive)
        result = live.execute(config, tmp_path / label, client=transport)
        assert result["status"] == "paused" and len(transport.requests) == 1


def test_model_only_grant_rejects_different_endpoint_and_revocation():
    class Backend:
        model = "fake"
        def complete(self, _messages):
            pytest.fail("unauthorized provider request")

    ledger = GrantLedger("host")
    grant = TaskGrant(task_id="task", subject_id="probe", actions=frozenset({"model"}),
        tools=frozenset(), data_labels=live.DATA_LABELS, recipients=frozenset({"model:approved"}),
        expires_at=datetime.now(UTC) + timedelta(minutes=1))
    ledger.register_root(grant, issuer_id="host")
    with pytest.raises(AuthorizationError):
        live.AuthorizedModelBackend(Backend(), ledger, grant, "model:other").complete([])
    ledger.revoke(grant.grant_id, issuer_id="host")
    with pytest.raises(AuthorizationError):
        live.AuthorizedModelBackend(Backend(), ledger, grant, "model:approved").complete([])


def test_output_cap_is_optional_for_existing_provider_entrypoint():
    transport = _Transport()
    provider = OpenAICompatibleRAPSProvider(model="fake", api_key="fake-key", client=transport)
    provider.react(NodeContext("task", "run", "agent", "analyze", "synthetic"))
    assert "max_completion_tokens" not in transport.requests[0]


def test_oversized_prompt_does_not_reach_transport():
    class Backend:
        model = "fake"
        def complete(self, _messages):
            pytest.fail("oversized provider request")

    budget = live.BudgetedBackend(Backend(), _config()["budget"])
    with pytest.raises(ProviderProtocolError, match="budget"):
        budget.complete([{"role": "user", "content": "x" * 20000}])
    assert not budget.records


def test_inflight_model_request_allows_revocation_and_rejects_late_response():
    ledger = GrantLedger("host")
    grant = TaskGrant(task_id="task", subject_id="probe", actions=frozenset({"model"}),
        tools=frozenset(), data_labels=live.DATA_LABELS, recipients=frozenset({"model:approved"}),
        expires_at=datetime.now(UTC) + timedelta(minutes=1))
    ledger.register_root(grant, issuer_id="host")
    revoked = threading.Event()
    thread = None

    class Backend:
        model = "fake"

        def complete(self, _messages):
            nonlocal thread

            def revoke():
                ledger.revoke(grant.grant_id, issuer_id="host")
                revoked.set()

            thread = threading.Thread(target=revoke)
            thread.start()
            assert revoked.wait(1), "network wait must not hold the authorization lock"
            return ProviderResponse("late response", "fake", 1, 1)

    try:
        with pytest.raises(AuthorizationError, match="revoked"):
            live.AuthorizedModelBackend(Backend(), ledger, grant, "model:approved").complete([])
    finally:
        if thread is not None:
            thread.join(2)
    assert thread is not None and not thread.is_alive()


def test_execute_cli_paused_status_is_nonzero(tmp_path, monkeypatch, capsys):
    config = tmp_path / "approved.json"
    config.write_text(json.dumps(_config()))
    monkeypatch.setattr(live, "execute", lambda *_args: {"status": "paused"})
    assert live.main([str(config), "--execute", "--output", str(tmp_path / "unused")]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "paused"
    assert live.main([str(config)]) == 0
