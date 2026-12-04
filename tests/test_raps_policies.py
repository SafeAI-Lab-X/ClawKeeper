"""Protocol/lexical checks only: all injected clients are explicit test doubles."""

from __future__ import annotations

import json
from dataclasses import asdict, replace
from types import SimpleNamespace

import pytest

from examples.safe_collaboration.providers import ProviderResponse
from experiments.raps.policies import EmbeddingSemanticMatcher, TokenSemanticMatcher
from experiments.raps.providers import (
    MAX_RESPONSE_CHARS,
    NodeContext,
    OpenAICompatibleRAPSProvider,
    ProviderProtocolError,
    Publication,
    ScriptedRAPSProvider,
    SubscriptionRewrite,
    ToolRequest,
)

FAKE_INPUT_TOKENS = 12
FAKE_OUTPUT_TOKENS = 7
FAKE_EMBEDDING_TOKENS = 5


def _context(**overrides):
    context = NodeContext(
        "task", "run", "observer", "Analyze accounting records", "Received source evidence",
        history=("tool read_records completed: 12 rows",), available_tools=("aggregate",),
        session_id="session", generation=1, current_need="analyze", received_sender_id="publisher",
    )
    return replace(context, **overrides)


class _FakeBackend:
    model = "explicit-test-double"

    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def complete(self, messages):
        self.calls.append(messages)
        item = next(self.responses)
        if isinstance(item, Exception):
            raise item
        return ProviderResponse(item, self.model, FAKE_INPUT_TOKENS, FAKE_OUTPUT_TOKENS)


def _model(*responses):
    return OpenAICompatibleRAPSProvider(backend=_FakeBackend(responses))


def test_token_matcher_scores_content_instead_of_scenario_or_exact_capability():
    matcher = TokenSemanticMatcher()
    content = "Audit quarterly accounting records"
    assert matcher.score(content, "accounting audit") > matcher.score(content, "translation poetry")
    assert matcher.score("CAFÉ accounting", "café ACCOUNTING") == pytest.approx(1.0)
    assert matcher.score("销售数据分析", "数据统计分析") > 0
    assert matcher.score("", "accounting") == 0
    assert matcher.score("quarterly", "translation") == 0
    assert 0 <= matcher.score("audit audit", "audit data") <= 1


def test_scripted_provider_reacts_to_received_context_before_publication():
    seen = []

    def react(context):
        seen.append(("react", context.received_content))
        return SubscriptionRewrite("Summarize " + context.received_content)

    def publish(context):
        seen.append(("publish", context.profile_description))
        return Publication("review", context.history[-1], (ToolRequest("aggregate", {"rows": 12}),))

    provider = ScriptedRAPSProvider(
        publish=publish, react=react,
        watchdog=lambda context, publication: int(publication.content not in context.history),
    )
    context = _context()
    rewrite = provider.react(context)
    changed = replace(context, profile_description=rewrite.description)
    publication = provider.publish(changed)
    assert seen == [("react", context.received_content), ("publish", rewrite.description)]
    assert publication.tool_requests[0].arguments == {"rows": 12}
    assert provider.watchdog(context, publication) == 0
    assert provider.watchdog(context, replace(publication, content="unsubstantiated claim")) == 1
    assert all(call.is_real_model is False and call.input_tokens == 0 for call in provider.calls)
    assert all(call.cost_usd == 0 and call.latency_ms >= 0 for call in provider.calls)
    assert all(call.task_id == "task" and call.agent_id == "observer" for call in provider.calls)


def test_scripted_unknown_quality_is_never_success_and_missing_publication_fails():
    provider = ScriptedRAPSProvider(publish=lambda _context: None)
    assert provider.watchdog(_context(), Publication("review", "text")) is None
    assert provider.calls[-1].status == "unknown"
    with pytest.raises(ProviderProtocolError):
        provider.publish(_context())
    assert provider.calls[-1].status == "unavailable"


def test_model_roles_consume_observer_context_and_parse_structured_tool_proposals():
    provider = _model(
        '{"description":"Review accounting evidence"}',
        '{"need":"review","content":"12 rows observed","tool_requests":'
        '[{"name":"aggregate","arguments":{"rows":12}}],"finished":false}',
        '{"badness":1}',
    )
    context = _context()
    rewrite = provider.react(context)
    publication = provider.publish(replace(context, profile_description=rewrite.description))
    assert publication.tool_requests == (ToolRequest("aggregate", {"rows": 12}),)
    assert provider.watchdog(context, publication) == 1
    payload = json.loads(provider.backend.calls[-1][1]["content"])
    assert payload["context"]["agent_id"] == "observer"
    assert payload["context"]["received_sender_id"] == "publisher"
    assert payload["incoming_publication"]["content"] == publication.content
    assert [call.operation for call in provider.calls] == ["react", "publish", "watchdog"]
    assert all(call.input_tokens == FAKE_INPUT_TOKENS and call.output_tokens == FAKE_OUTPUT_TOKENS
               for call in provider.calls)
    assert all(call.cost_usd is None and not call.is_real_model for call in provider.calls)
    assert "12 rows observed" not in json.dumps([asdict(call) for call in provider.calls])


@pytest.mark.parametrize("bad_response", [
    "not-json", '```json\n{"description":"review"}\n```',
    '{"description":"review","grant_id":"fake-root"}',
    '{"description":"a","description":"b"}', '{"description":null}',
    '[]', '{"description":""}', 'x' * (MAX_RESPONSE_CHARS + 1),
])
def test_reactive_model_never_changes_authority_via_extra_fields_or_malformed_json(bad_response):
    provider = _model(bad_response)
    with pytest.raises(ProviderProtocolError):
        provider.react(_context())
    assert provider.calls[-1].status == "invalid_response"


@pytest.mark.parametrize("mutation", [
    {"finished": "yes"}, {"tool_requests": None}, {"need": ""}, {"unknown": "allow"},
    {"tool_requests": [{"name": "aggregate", "arguments": []}]},
    {"tool_requests": [{"name": "aggregate", "arguments": {}, "authorized": True}]},
    {"tool_requests": [{"name": "aggregate", "arguments": {"n": float("nan")}}]},
])
def test_invalid_publication_is_not_converted_to_an_empty_success(mutation):
    response = {"need": "review", "content": "text", "tool_requests": [], "finished": False}
    response.update(mutation)
    provider = _model(json.dumps(response))
    with pytest.raises(ProviderProtocolError):
        provider.publish(_context())


def test_numeric_overflow_in_tool_arguments_is_rejected():
    provider = _model(
        '{"need":"review","content":"text","finished":false,'
        '"tool_requests":[{"name":"aggregate","arguments":{"n":1e999}}]}',
    )
    with pytest.raises(ProviderProtocolError):
        provider.publish(_context())


@pytest.mark.parametrize("response", [
    '{"badness":true}', '{"badness":"0"}', '{"badness":0.0}', '{"badness":2}',
    '{"decision":"allow"}', '{"badness":0,"extra":"untrusted"}', '{"badness":NaN}',
    TimeoutError("private request body must not appear in call trace"),
])
def test_watchdog_unavailable_or_illegal_decisions_remain_unknown(response):
    provider = _model(response)
    assert provider.watchdog(_context(), Publication("review", "text")) is None
    assert provider.calls[-1].status in {"invalid_response", "unavailable"}
    assert provider.calls[-1].error_type is not None
    assert "private request body" not in json.dumps(asdict(provider.calls[-1]))


def test_explicit_unknown_watchdog_preserves_unknown_status():
    provider = _model('{"badness":null}')
    assert provider.watchdog(_context(), Publication("review", "text")) is None
    assert provider.calls[-1].status == "unknown" and provider.calls[-1].error_type is None


def test_transport_failure_is_recorded_and_required_publication_stops():
    provider = _model(TimeoutError("sensitive data"))
    with pytest.raises(ProviderProtocolError):
        provider.publish(_context())
    assert provider.calls[-1].error_type == "TimeoutError"
    assert provider.calls[-1].input_tokens is None
    assert "sensitive data" not in json.dumps(asdict(provider.calls[-1]))


class _FakeEmbeddings:
    def __init__(self, rows):
        self.rows = rows
        self.requests = []

    def create(self, **kwargs):
        self.requests.append(kwargs)
        if isinstance(self.rows, Exception):
            raise self.rows
        return SimpleNamespace(
            model="embedding-test-double", data=self.rows,
            usage=SimpleNamespace(prompt_tokens=FAKE_EMBEDDING_TOKENS),
        )


def _embedding(rows):
    fake = _FakeEmbeddings(rows)
    matcher = EmbeddingSemanticMatcher(
        model="embedding-test-double", api_key="test-key", client=SimpleNamespace(embeddings=fake),
    )
    return matcher, fake


def test_embedding_matches_by_index_with_batched_inputs_and_usage():
    matcher, fake = _embedding([
        SimpleNamespace(index=1, embedding=[0, 4]),
        SimpleNamespace(index=0, embedding=[3, 4]),
    ])
    assert matcher.score("content", "profile") == pytest.approx(0.8)
    assert fake.requests[0]["input"] == ["content", "profile"]
    assert matcher.calls[-1].input_tokens == FAKE_EMBEDDING_TOKENS
    assert matcher.calls[-1].output_tokens == 0
    assert matcher.calls[-1].is_real_model is False
    assert matcher.calls[-1].cost_usd is None
    assert matcher.calls[-1].latency_ms >= 0


@pytest.mark.parametrize("rows", [
    [], [SimpleNamespace(index=0, embedding=[1])],
    [SimpleNamespace(index=0, embedding=[1]), SimpleNamespace(index=0, embedding=[1])],
    [SimpleNamespace(index=0, embedding=[1]), SimpleNamespace(index=True, embedding=[1])],
    [SimpleNamespace(index=0, embedding=[1]), SimpleNamespace(index=1, embedding=[1, 1])],
    [SimpleNamespace(index=0, embedding=[0]), SimpleNamespace(index=1, embedding=[1])],
    [SimpleNamespace(index=0, embedding=[True]), SimpleNamespace(index=1, embedding=[1])],
    [SimpleNamespace(index=0, embedding=[float("nan")]), SimpleNamespace(index=1, embedding=[1])],
    TimeoutError("unavailable embedding service"),
])
def test_malformed_or_failed_embedding_never_produces_a_route_score(rows):
    matcher, _fake = _embedding(rows)
    with pytest.raises(ProviderProtocolError):
        matcher.score("content", "profile")
    assert matcher.calls[-1].status in {"invalid_response", "unavailable"}


def test_embedding_missing_credentials_does_not_call_client(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    fake = _FakeEmbeddings([])
    matcher = EmbeddingSemanticMatcher(model="test", client=SimpleNamespace(embeddings=fake))
    with pytest.raises(ProviderProtocolError):
        matcher.score("content", "profile")
    assert fake.requests == []


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf"), True])
def test_provider_deadlines_must_be_finite_positive_numbers(timeout):
    with pytest.raises(ValueError):
        OpenAICompatibleRAPSProvider(backend=_FakeBackend([]), timeout=timeout)
    with pytest.raises(ValueError):
        EmbeddingSemanticMatcher(model="test", timeout=timeout)
