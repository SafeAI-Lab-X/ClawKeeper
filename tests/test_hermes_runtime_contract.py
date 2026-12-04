"""Required Hermes gates and host-bound observation, without a Hermes runtime."""

import sys
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from clawkeeper_core.adapters.hermes import install
from clawkeeper_core.learned_rules import make_snapshot
from tests.watcher_process import fake_hermes_modules

pytestmark = pytest.mark.usefixtures("isolated_learning")


@pytest.fixture
def host(monkeypatch):
    terminal, _, manager = fake_hermes_modules(
        lambda name, module: monkeypatch.setitem(sys.modules, name, module))
    client = Mock()
    client.sync_rules.return_value = make_snapshot([])
    client.evaluate.return_value = {"decision": "allow"}
    monkeypatch.setattr("clawkeeper_core.watcher.client.WatcherClient", lambda **_kw: client)

    def attach(session="session", *, judge=None, watcher=True, **identity):
        agent = SimpleNamespace(session_id=session, tool_start_callback=None,
                                tool_complete_callback=None, **identity)
        judge = judge or Mock()
        judge.evaluate.return_value = {"decision": "continue"}
        install(judge, agent, pre_guards=[], post_guards=[],
                watcher_url="http://mock-watcher" if watcher else None)
        return agent, judge, manager._hooks["pre_tool_call"][0]

    return SimpleNamespace(attach=attach, client=client, terminal=terminal)


def _dispatch(hook, **metadata):
    handler = Mock()
    decision = hook(tool_name="read_file", args={"path": "README.md"}, **metadata)
    if decision is None:
        handler()
    return decision, handler


@pytest.mark.parametrize("response", [None, [], {}, {"decision": "once"}, {"decision": "ALLOW"},
                                     {"decision": True}, {"decision": "ask"}, {"decision": "deny"}])
def test_required_watcher_without_explicit_allow_never_dispatches(host, response):
    agent, _, hook = host.attach()
    host.client.evaluate.return_value = response
    decision, handler = _dispatch(hook)
    assert decision["action"] == "block"
    handler.assert_not_called()
    assert agent._clawkeeper_decisions[-1]["hermes_return"] == "deny"


def test_required_watcher_exception_blocks_but_explicit_allow_dispatches(host):
    _, _, hook = host.attach()
    host.client.evaluate.side_effect = TimeoutError("unavailable")
    decision, handler = _dispatch(hook)
    assert decision["action"] == "block"
    handler.assert_not_called()
    host.client.evaluate.side_effect = None
    decision, handler = _dispatch(hook)
    assert decision is None
    handler.assert_called_once()


def test_guard_and_watcher_receive_host_identity_not_tool_metadata(host):
    agent, judge, _ = host.attach(task_id="task", run_id="run", agent_id="worker")
    seen = []
    install(judge, agent, pre_guards=[lambda event: seen.append(dict(event))],
            post_guards=[], watcher_url="http://mock-watcher")
    _, _, hook = host.attach("another", watcher=False)
    # Existing router keeps both owners and selects the explicit host session.
    decision, handler = _dispatch(hook, session_id="session", tool_call_id="call")
    assert decision is None
    handler.assert_called_once()
    expected = {"session_id": "session", "task_id": "task", "run_id": "run",
                "agent_id": "worker", "tool_call_id": "call"}
    assert all(seen[0][key] == value for key, value in expected.items())
    assert all(host.client.evaluate.call_args.kwargs[key] == value for key, value in expected.items())
    assert _dispatch(hook, session_id="session", task_id="forged")[0]["action"] == "block"


def test_shared_session_agents_cannot_replace_each_other_or_use_ambiguous_identity(host):
    first, _, _ = host.attach(agent_id="first")
    second, _, hook = host.attach(agent_id="second")
    assert _dispatch(hook, session_id="session")[0]["action"] == "block"
    decision, handler = _dispatch(hook, session_id="session", agent_id="first")
    assert decision is None
    handler.assert_called_once()
    assert host.client.evaluate.call_args.kwargs["agent_id"] == "first"
    assert first is not second
    assert _dispatch(hook, session_id="session", agent_id="unknown")[0]["action"] == "block"


def test_global_approval_cannot_use_last_installed_agents_history(host):
    _, first, _ = host.attach("first", watcher=False)
    _, second, _ = host.attach("second", watcher=False)
    first.evaluate.return_value = {"decision": "continue"}
    second.evaluate.return_value = {"decision": "stop"}
    assert host.terminal.callback("ls -la") == "deny"
    first.evaluate.assert_not_called()
    second.evaluate.assert_not_called()
    assert host.terminal.callback("ls -la", session_id="first") == "once"
    assert host.terminal.callback("ls -la", session_id="second") == "deny"
    assert host.terminal.callback("ls -la", session_id="unknown") == "deny"


def test_approval_judge_failure_cannot_authorize_native_callback(host):
    _, judge, _ = host.attach(watcher=False)
    judge.evaluate.side_effect = RuntimeError("judge unavailable")
    assert host.terminal.callback("ls -la") == "deny"


def test_keyword_and_late_observers_preserve_pre_execution_identity(host):
    agent, judge, hook = host.attach(task_id="old-task", run_id="old-run", agent_id="worker")
    assert _dispatch(hook, tool_call_id="call")[0] is None
    agent.task_id, agent.run_id, agent.session_id = "new-task", "new-run", "new-session"
    agent.tool_start_callback(tool_call_id="call", tool_name="read_file", args={})
    agent.tool_complete_callback(tool_call_id="call", tool_name="read_file", args={}, result="ok")
    events = [call.args[0] for call in judge.profiler.update.call_args_list]
    assert [event.payload["phase"] for event in events] == ["started", "completed"]
    assert all(event.session_id == "session" and event.payload["task_id"] == "old-task"
               and event.payload["run_id"] == "old-run" for event in events)
    assert events[-1].payload["task_success"] is None
    assert not agent._clawkeeper_call_identity


def test_conflicting_call_id_is_blocked_before_dispatch(host):
    _, _, hook = host.attach()
    assert _dispatch(hook, tool_call_id="same", task_id="first")[0] is None
    result, handler = _dispatch(hook, tool_call_id="same", task_id="other")
    assert result["action"] == "block"
    handler.assert_not_called()


def test_denied_calls_do_not_exhaust_pending_identity_capacity(host, monkeypatch):
    agent, _, hook = host.attach()
    monkeypatch.setattr("clawkeeper_core.adapters.hermes._MAX_PENDING_CALLS", 1)
    host.client.evaluate.return_value = {"decision": "deny"}
    assert _dispatch(hook, tool_call_id="denied")[0]["action"] == "block"
    host.client.evaluate.return_value = {"decision": "allow"}
    assert _dispatch(hook, tool_call_id="accepted")[0] is None
    assert list(agent._clawkeeper_call_identity) == ["accepted"]
    result, handler = _dispatch(hook, tool_call_id="over-capacity")
    assert result["action"] == "block"
    handler.assert_not_called()
    agent.tool_complete_callback(tool_call_id="accepted", tool_name="read_file", result="ok")
    assert _dispatch(hook, tool_call_id="next")[0] is None


def test_guard_deadline_blocks_handler_and_late_guard_cannot_authorize(host, monkeypatch):
    agent, judge, _ = host.attach(watcher=False)
    release = threading.Event()
    monkeypatch.setattr("clawkeeper_core.adapters.hermes._GUARD_TIMEOUT_S", 0.01)

    def slow(_event):
        release.wait(1)

    install(judge, agent, pre_guards=[slow], post_guards=[])
    _, _, hook = host.attach("unrelated", watcher=False)
    try:
        result, handler = _dispatch(hook, session_id="session")
        assert result["action"] == "block"
        handler.assert_not_called()
    finally:
        release.set()
