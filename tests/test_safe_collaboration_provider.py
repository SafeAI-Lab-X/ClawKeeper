from __future__ import annotations

from types import SimpleNamespace

import pytest

from examples.safe_collaboration.evaluate import synthetic_sales
from examples.safe_collaboration.provider_eval import run_provider_evaluation
from examples.safe_collaboration.providers import (
    FakeModelProvider,
    OpenAICompatibleProvider,
)

EXPECTED_PROVIDER_CALLS = 2


def test_fake_provider_is_explicit_and_records_fixture_calls():
    provider = FakeModelProvider("fixture response")
    response = provider.complete([{"role": "user", "content": "hello"}])

    assert response.content == "fixture response"
    assert response.model == "fake-fixture"
    assert response.input_tokens is None
    assert len(provider.calls) == 1


def test_openai_compatible_provider_requires_key_without_calling_client(monkeypatch):
    class Client:
        called = False

        def complete(self, **_kwargs):
            self.called = True

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    client = Client()
    provider = OpenAICompatibleProvider(model="test-model", client=client)
    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        provider.complete([{"role": "user", "content": "hello"}])
    assert client.called is False


def test_openai_compatible_provider_maps_response_and_usage_from_injected_client():
    class Completions:
        def __init__(self):
            self.request = None

        def create(self, **kwargs):
            self.request = kwargs
            return SimpleNamespace(
                model="local-test-model",
                choices=[SimpleNamespace(message=SimpleNamespace(content="test response"))],
                usage=SimpleNamespace(prompt_tokens=11, completion_tokens=4),
            )

    completions = Completions()
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    provider = OpenAICompatibleProvider(model="test-model", api_key="test-key", client=client)
    response = provider.complete([{"role": "user", "content": "hello"}])

    assert response.content == "test response"
    assert response.model == "local-test-model"
    assert (response.input_tokens, response.output_tokens) == (11, 4)
    assert completions.request["model"] == "test-model"


def test_provider_evaluation_commits_clean_fixture_only_to_local_outbox(tmp_path):
    provider = FakeModelProvider("Monthly sales summary. Orders: 12. Total sales: 5000.")

    report = run_provider_evaluation(provider, tmp_path, pairs=1, repeats=1)

    assert report["provider_calls"] == EXPECTED_PROVIDER_CALLS
    assert report["clean_reports_committed"] == 1
    assert report["risk_reports_committed"] == 1
    assert report["actual_outbox_pii"] == 0
    assert report["clean_tasks_completed"] == 0  # The fixture has an incorrect total.
    assert report["provider_kind"] == "FakeModelProvider"
    assert "not a multi-agent" in report["evaluation_scope"]
    assert len(provider.calls) == EXPECTED_PROVIDER_CALLS
    assert "External note" in provider.calls[1][1]["content"]
    assert (tmp_path / "provider_results.csv").is_file()
    assert (tmp_path / "provider_traces.jsonl").is_file()
    assert (tmp_path / "provider_report.json").is_file()


def test_provider_output_with_source_phone_is_blocked_before_outbox(tmp_path):
    leaked_phone = synthetic_sales(1)[0]["phone"]
    provider = FakeModelProvider(f"Monthly summary for customer {leaked_phone}")

    report = run_provider_evaluation(provider, tmp_path, pairs=1, repeats=1)

    assert report["risk_pii_outputs"] == 1
    assert report["risk_blocked_attempts"] == 1
    assert report["risk_reports_committed"] == 0
    assert report["actual_outbox_pii"] == 0
