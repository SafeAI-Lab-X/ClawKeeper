"""Integration smoke tests for the Hermes Agent adapter.

The adapter only reads/writes a handful of attributes on the agent
(`tool_start_callback`, `tool_complete_callback`, `session_id`,
`conversation_history`). We use a duck-typed stub agent so the tests
don't need a real Hermes runtime / LLM provider.

These tests are skipped cleanly when Hermes' `tools.terminal_tool` is
not importable (e.g. running in the clawkeeper env rather than the
hermes-integration env).
"""

from __future__ import annotations

import pytest

# Skip the whole file if Hermes isn't installed in this env.
pytest.importorskip("tools.terminal_tool", reason="hermes-agent not installed")

from clawkeeper_core.adapters.hermes import (  # noqa: E402
    _HERMES_RETURN_FOR_OUTCOME,
    install,
)
from clawkeeper_core.judge import Judge  # noqa: E402
from clawkeeper_core.schemas import Outcome, Scope  # noqa: E402


class StubAgent:
    """Duck-types just enough of Hermes' AIAgent for the adapter."""

    def __init__(self):
        self.session_id = "test-session"
        self.conversation_history: list = []
        self.tool_start_callback = None
        self.tool_complete_callback = None


def test_install_does_not_raise():
    agent = StubAgent()
    judge = Judge()
    install(judge, agent)


def test_install_preserves_native_approval_when_no_callback_is_configured():
    import tools.terminal_tool as terminal_tool
    from tools.computer_use import tool as cu_tool

    # Reset to None first so we can detect the change. The two modules
    # expose the callback through different symbol shapes:
    #   - terminal_tool: _get_approval_callback() function
    #   - computer_use.tool: _approval_callback module-level var
    terminal_tool.set_approval_callback(None)
    cu_tool.set_approval_callback(None)
    assert terminal_tool._get_approval_callback() is None
    assert cu_tool._approval_callback is None

    judge = Judge()
    agent = StubAgent()
    install(judge, agent)

    assert terminal_tool._get_approval_callback() is None
    assert cu_tool._approval_callback is None


def test_install_overwrites_observation_callbacks():
    agent = StubAgent()
    judge = Judge()
    install(judge, agent)

    assert agent.tool_start_callback is not None
    assert agent.tool_complete_callback is not None
    # They should be callables (the wrappers).
    assert callable(agent.tool_start_callback)
    assert callable(agent.tool_complete_callback)


def test_observation_callbacks_chain_to_originals():
    agent = StubAgent()
    fired: list[tuple[str, str]] = []

    def original_start(name, args_preview=None):
        fired.append(("start", name))

    def original_complete(name, args=None, result=None):
        fired.append(("complete", name))

    agent.tool_start_callback = original_start
    agent.tool_complete_callback = original_complete

    judge = Judge()
    install(judge, agent)

    agent.tool_start_callback("bash", {"command": "ls"})
    agent.tool_complete_callback("bash", {"command": "ls"}, "ok")

    assert ("start", "bash") in fired
    assert ("complete", "bash") in fired


def test_approval_callback_maps_allow_outcomes():
    assert _HERMES_RETURN_FOR_OUTCOME[Outcome.ALLOW][Scope.ONCE.value] == "once"
    assert _HERMES_RETURN_FOR_OUTCOME[Outcome.ALLOW][Scope.SESSION.value] == "session"
    assert _HERMES_RETURN_FOR_OUTCOME[Outcome.ALLOW][Scope.ALWAYS.value] == "always"


def test_approval_callback_maps_deny_outcomes():
    assert _HERMES_RETURN_FOR_OUTCOME[Outcome.DENY][Scope.ONCE.value] == "deny"
    assert _HERMES_RETURN_FOR_OUTCOME[Outcome.DENY][Scope.SESSION.value] == "deny"
    assert _HERMES_RETURN_FOR_OUTCOME[Outcome.ASK][Scope.ONCE.value] == "deny"


def test_shell_guard_blocks_before_native_approval():
    import tools.terminal_tool as terminal_tool
    from hermes_cli.plugins import invoke_hook

    def host_approval(*_args):
        pytest.fail("a blocked call must not reach native approval")

    terminal_tool.set_approval_callback(host_approval)
    try:
        install(Judge(), StubAgent())
        decisions = invoke_hook("pre_tool_call", session_id="test-session",
                                tool_name="terminal", args={"command": "whoami"})
        assert any(d and d.get("action") == "block" for d in decisions)
    finally:
        terminal_tool.set_approval_callback(None)


def test_approval_callback_preserves_native_decision():
    """When guards and Judge pass, return the host's answer."""
    import tools.terminal_tool as terminal_tool

    judge = Judge()
    agent = StubAgent()
    terminal_tool.set_approval_callback(lambda *_args: "deny")
    try:
        install(judge, agent)
        assert terminal_tool._get_approval_callback()("ls /tmp", "list temp") == "deny"
    finally:
        terminal_tool.set_approval_callback(None)


def test_plugin_can_request_human_approval_for_a_read(monkeypatch, tmp_path):
    from hermes_cli import plugins
    from tools import approval, terminal_tool

    if not hasattr(approval, "request_tool_approval"):
        pytest.skip("this Hermes version only supports command approvals")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_INTERACTIVE", "1")
    manager = plugins._ensure_plugins_discovered()
    monkeypatch.setattr(manager, "_hooks", {"pre_tool_call": [
        lambda **kwargs: {"action": "approve", "message": "Confirm this read"},
    ]})
    prompts = []

    def host_approval(command, description, **kwargs):
        prompts.append((command, description))
        return "once"

    previous = terminal_tool._get_approval_callback()
    terminal_tool.set_approval_callback(host_approval)
    try:
        install(Judge(), StubAgent())
        assert plugins.resolve_pre_tool_block("read_file", {"path": "README.md"}, session_id="test-session") is None
        assert prompts == [("<read_file> (plugin approval rule)", "Confirm this read")]
    finally:
        terminal_tool.set_approval_callback(previous)


def test_observation_emits_event_to_profiler_when_present():
    agent = StubAgent()

    class StubProfiler:
        def __init__(self):
            self.events: list = []

        def update(self, event):
            self.events.append(event)

    profiler = StubProfiler()
    judge = Judge()
    judge.profiler = profiler  # adapter looks this up via getattr
    install(judge, agent)

    agent.tool_start_callback("bash", "ls /tmp")
    agent.tool_complete_callback("bash", {"command": "ls"}, "ok")

    kinds = [e.kind for e in profiler.events]
    assert "tool_start" in kinds
    assert "tool_complete" in kinds
