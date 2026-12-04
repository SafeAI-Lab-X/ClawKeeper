"""Watcher error handling and observational identity/phase boundaries."""

# Fixture sizes and imports keep individual boundary checks readable.
# ruff: noqa: PLR2004

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient

from clawkeeper_core.watcher import agent, daemon, tools
from clawkeeper_core.watcher.client import WatcherClient
from clawkeeper_core.watcher.policy import apply_post_filter

pytestmark = pytest.mark.usefixtures("isolated_learning")


def model_result(decision="allow"):
    return SimpleNamespace(content=json.dumps({
        "decision": decision, "reason": "fixture", "severity": "low",
        "signals": [], "confidence": 0.0,
    }))


def attach_transport(client, handler):
    client._client.close()
    client._client = httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("payload", [
    {}, [], None, "allow", {"decision": None}, {"decision": []},
    {"decision": "approved"}, {"decision": "allow", "error": "check failed"},
])
def test_malformed_response_cannot_use_transport_allow_opt_out(payload):
    with WatcherClient("http://watcher", on_unavailable="allow") as client:
        attach_transport(client, lambda request: httpx.Response(200, json=payload))
        response = client.evaluate(session_id="s", tool_name="terminal", args={})
    assert response["decision"] == "ask"
    assert response["signals"] == ["watcher_invalid_response"]


def test_non_json_response_pauses_but_transport_opt_out_remains_explicit():
    with WatcherClient("http://watcher", on_unavailable="allow") as client:
        attach_transport(client, lambda request: httpx.Response(200, text="not JSON"))
        assert client.evaluate(session_id="s", tool_name="terminal", args={})["decision"] == "ask"

        def unavailable(request):
            raise httpx.ReadTimeout("fixture timeout", request=request)

        attach_transport(client, unavailable)
        assert client.evaluate(session_id="s", tool_name="terminal", args={})["decision"] == "allow"
        client.on_unavailable = "ask"
        assert client.evaluate(session_id="s", tool_name="terminal", args={})["decision"] == "ask"


@pytest.mark.parametrize("decision", ["allow", "ask", "deny"])
def test_valid_client_decisions_and_optional_identity_wire_compatibility(decision):
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"decision": decision})

    with WatcherClient("http://watcher") as client:
        attach_transport(client, handler)
        legacy = dict(session_id="s", tool_name="terminal", args={"command": "pwd"})
        assert client.evaluate(**legacy) == {"decision": decision}
        identity = dict(task_id="t", run_id="r", agent_id="a", tool_call_id="c")
        assert client.evaluate(**legacy, **identity) == {"decision": decision}
    assert requests[0] == {**legacy, "stated_intent": None}
    assert requests[1] == {**requests[0], **identity}


@pytest.mark.parametrize("bad_result", [
    [], {}, {"block": False, "outcome": "ask"}, {"block": False, "reason": []},
])
def test_guard_invalid_decisions_cannot_allow_or_trigger_learning(monkeypatch, bad_result):
    monkeypatch.setattr(tools, "_PRE_TOOL_GUARDS", (lambda event: bad_result,))
    learn = Mock()
    monkeypatch.setattr(agent, "_maybe_learn", learn)
    watcher = agent.Watcher(model=lambda messages: model_result(), history=tools.SessionHistory())
    result = watcher.evaluate(session_id="s", tool_name="terminal", args={})
    assert result.decision == "ask"
    assert result.deterministic_findings[0]["finding_kind"] == "error"
    learn.assert_not_called()


@pytest.mark.parametrize("failure", ["exception", "timeout"])
def test_guard_failure_has_finite_deadline_and_cannot_allow(monkeypatch, failure):
    release = threading.Event()
    seen = []

    def guard(event):
        seen.append(event)
        if failure == "exception":
            raise RuntimeError("fixture failure")
        release.wait(2)
        return {"block": False}

    monkeypatch.setattr(tools, "_PRE_TOOL_GUARDS", (guard,))
    learn = Mock()
    monkeypatch.setattr(agent, "_maybe_learn", learn)
    watcher = agent.Watcher(
        model=lambda messages: model_result(), history=tools.SessionHistory(), guard_timeout_s=0.02,
    )
    try:
        result = watcher.evaluate(
            session_id="s", task_id="t", run_id="r", agent_id="a", tool_call_id="c",
            tool_name="terminal", args={},
        )
        assert result.decision == "ask"
        finding, = result.deterministic_findings
        assert finding["finding_kind"] == "error"
        assert finding["evidence"]["failure"] == (
            "RuntimeError" if failure == "exception" else "TimeoutError"
        )
        assert {key: seen[0][key] for key in ("session_id", "task_id", "run_id", "agent_id", "tool_call_id")} == {
            "session_id": "s", "task_id": "t", "run_id": "r", "agent_id": "a", "tool_call_id": "c",
        }
        learn.assert_not_called()
    finally:
        release.set()


def test_postfilter_treats_legacy_observational_error_as_unknown():
    result = apply_post_filter(
        watcher_proposal={"decision": "allow", "reason": "fine"},
        deterministic_findings=[{"block": False, "error": "guard unavailable"}],
    )
    assert result["decision"] == "ask" and result["post_filter_overrode"]


@pytest.mark.parametrize("bad_json", ["garbage", '{"decision": []}'])
def test_invalid_model_output_cannot_opt_out_to_allow(monkeypatch, bad_json):
    monkeypatch.setattr(tools, "_PRE_TOOL_GUARDS", ())
    watcher = agent.Watcher(
        model=lambda messages: SimpleNamespace(content=bad_json), fail_safe="allow",
        history=tools.SessionHistory(),
    )
    result = watcher.evaluate(session_id="s", tool_name="terminal", args={})
    assert result.decision == "ask"


def test_proposal_decision_and_host_observation_are_distinct(monkeypatch):
    monkeypatch.setattr(tools, "_PRE_TOOL_GUARDS", ())
    history = tools.SessionHistory()
    watcher = agent.Watcher(model=lambda messages: model_result("deny"), history=history)
    scope = dict(task_id="t", run_id="r", agent_id="a")
    watcher.evaluate(session_id="s", tool_name="terminal", args={}, tool_call_id="denied", **scope)
    denied, = history.recent_calls("s", **scope)
    assert denied["phase"] == "denied" and denied["observation"] == "evaluation"
    watcher.model = lambda messages: model_result("allow")
    watcher.evaluate(session_id="s", tool_name="terminal", args={}, tool_call_id="allowed", **scope)
    assert history.recent_calls("s", **scope)[-1]["phase"] == "proposed"

    receipt = dict(phase="started", tool_call_id="allowed", **scope)
    assert watcher.record_execution("s", "terminal", **receipt)
    assert not watcher.record_execution("s", "terminal", **receipt)
    assert watcher.record_execution(
        "s", "terminal", phase="completed", tool_call_id="allowed", result_ref="artifact:result", **scope,
    )
    with pytest.raises(ValueError, match="conflicting"):
        watcher.record_execution(
            "s", "terminal", phase="completed", tool_call_id="allowed", result_ref="artifact:forged", **scope,
        )
    rows = history.recent_calls("s", **scope)
    assert [row["phase"] for row in rows] == ["denied", "proposed", "started", "completed"]
    assert rows[-1]["result_ref"] == "artifact:result"
    with pytest.raises(ValueError, match="host identity"):
        watcher.record_execution("s", "terminal", phase="failed", tool_call_id="c", task_id="", run_id="r", agent_id="a")


def test_concurrent_scopes_never_share_intents_or_tool_history(monkeypatch):
    monkeypatch.setattr(tools, "_PRE_TOOL_GUARDS", ())
    barrier = threading.Barrier(2)
    prompts = []

    def model(messages):
        prompt = messages[-1]["content"]
        prompts.append(prompt)
        barrier.wait(timeout=2)
        return model_result()

    watcher = agent.Watcher(model=model, history=tools.SessionHistory())

    def evaluate_task(task):
        scope = dict(task_id=task, run_id="run", agent_id="agent")
        for call in range(2):
            watcher.evaluate(
                session_id="same-session", tool_name="terminal", args={"command": f"{task}-{call}"},
                stated_intent=f"intent-{task}", tool_call_id=f"{task}-{call}", **scope,
            )
        return watcher.history.recent_calls("same-session", **scope)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first, second = list(executor.map(evaluate_task, ("task-A", "task-B")))
    assert {row["task_id"] for row in first} == {"task-A"}
    assert {row["task_id"] for row in second} == {"task-B"}
    assert watcher.history.recent_calls("same-session") == []
    assert watcher.history.stated_intent("same-session") == ""
    for prompt in prompts:
        assert ("task-A" in prompt) != ("task-B" in prompt)
    assert any("phase=proposed" in prompt for prompt in prompts)


@pytest.mark.parametrize("other", [
    {"task_id": "other"}, {"run_id": "other"}, {"agent_id": "other"},
])
def test_each_identity_component_partitions_history(other):
    history = tools.SessionHistory()
    scope = dict(task_id="t", run_id="r", agent_id="a")
    history.remember_call("s", "terminal", {"command": "private"}, **scope)
    history.set_intent("s", "private intent", **scope)
    assert history.recent_calls("s", **{**scope, **other}) == []
    assert history.stated_intent("s", **{**scope, **other}) == ""


def test_daemon_identity_is_partition_metadata_never_execution_proof(monkeypatch):
    monkeypatch.setattr(tools, "_PRE_TOOL_GUARDS", ())
    monkeypatch.setattr(daemon, "apply_learned_patterns", lambda: None)
    watcher = agent.Watcher(model=lambda messages: model_result(), history=tools.SessionHistory())
    scope = dict(task_id="t", run_id="r", agent_id="a")
    with TestClient(daemon.build_app(watcher)) as client:
        assert client.post("/watcher/intent", json={"session_id": "s", "intent": "scoped", **scope}).status_code == 200
        response = client.post("/watcher/evaluate", json={
            "session_id": "s", "tool_name": "terminal", "args": {},
            "tool_call_id": "c", "phase": "completed", **scope,
        })
        assert response.status_code == 200 and response.json()["decision"] == "allow"
        assert watcher.history.stated_intent("s", **scope) == "scoped"
        row, = watcher.history.recent_calls("s", **scope)
        assert row["phase"] == "proposed" and row["observation"] == "evaluation"
        assert client.post("/watcher/execution", json={"phase": "completed"}).status_code == 404
        session, = client.get("/watcher/sessions").json()["sessions"]
        assert session == {"id": "s", "calls": 1, "intent": "scoped", **scope}
