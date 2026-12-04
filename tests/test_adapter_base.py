"""Unit tests for clawkeeper_core.adapters.base."""

from __future__ import annotations

from contextvars import ContextVar
from importlib import import_module
from threading import BoundedSemaphore, Event

import pytest

from clawkeeper_core import execution, learned_rules
from clawkeeper_core.adapters import base
from clawkeeper_core.adapters.base import (
    BaseAdapter,
    make_event,
    run_guard_chain,
    run_pre_tool_guards,
)


def _allow_all_guard(event):
    return {"block": False, "outcome": "allow", "source": "test:allow_all",
            "severity": "low", "reason": "ok", "evidence": {}}


def _deny_aws_guard(event):
    cmd = (event.get("params") or {}).get("command", "")
    if ".aws/" in cmd:
        return {"block": True, "outcome": "deny", "source": "test:deny_aws",
                "severity": "critical", "reason": "AWS path", "evidence": {}}
    return None


def _silent_guard(event):
    return None


def _broken_guard(event):
    raise RuntimeError("boom")


# ── run_guard_chain semantics ───────────────────────────────────────────────


def test_chain_stops_on_first_block():
    ev = make_event(tool_name="bash", command="cat ~/.aws/credentials")
    blocking, all_decisions = run_guard_chain(
        [_silent_guard, _deny_aws_guard, _allow_all_guard],
        ev,
        stop_on_block=True,
    )
    assert blocking is not None
    assert blocking["source"] == "test:deny_aws"
    # _allow_all_guard should NOT have fired (stop_on_block=True)
    assert all(d["source"] != "test:allow_all" for d in all_decisions)


def test_chain_continues_when_no_block():
    ev = make_event(tool_name="bash", command="ls -la")
    blocking, all_decisions = run_guard_chain([_silent_guard, _allow_all_guard], ev)
    assert blocking is None
    # _allow_all_guard fired (returned a non-None allow decision)
    assert any(d["source"] == "test:allow_all" for d in all_decisions)


def test_chain_does_not_propagate_guard_exceptions():
    ev = make_event(tool_name="bash", command="ls")
    blocking, all_decisions = run_guard_chain([_broken_guard, _allow_all_guard], ev)
    # The broken guard should be recorded as an "allow" fall-open, not propagated.
    assert blocking is None
    sources = [d["source"] for d in all_decisions]
    assert "test:allow_all" in sources


def test_pre_tool_guard_errors_pause_and_cannot_hide_a_deny():
    event = make_event(tool_name="custom_runner", command="cat ~/.aws/credentials")
    review, _ = run_pre_tool_guards(event, [_broken_guard, _allow_all_guard])
    assert review["outcome"] == "ask"
    deny, _ = run_pre_tool_guards(event, [_broken_guard, _deny_aws_guard])
    assert deny["outcome"] == "deny"


def test_make_event_shape():
    ev = make_event(tool_name="terminal", command="ls", description="list files")
    assert ev["toolName"] == "terminal"
    assert ev["params"]["command"] == "ls"
    assert ev["params"]["description"] == "list files"
    assert ev["direction"] == "pre_tool_call"


def test_make_event_with_content():
    ev = make_event(tool_name="web_extract", command="", content="page body")
    assert ev["content"] == "page body"


# ── BaseAdapter usability check ────────────────────────────────────────────


class _DummyAdapter(BaseAdapter):
    def install(self, host):
        self.installed = host

    def uninstall(self):
        self.installed = None


def test_dummy_adapter_dispatches_guards():
    adapter = _DummyAdapter(guards=[_deny_aws_guard])
    ev = make_event(tool_name="bash", command="cat ~/.aws/credentials")
    decision = adapter._dispatch_pre_tool_call(ev)
    assert decision is not None and decision["block"]
    # decision_log accumulates
    assert any(d["source"] == "test:deny_aws" for d in adapter.decisions)


def test_dummy_adapter_post_dispatch_does_not_short_circuit():
    """post_guards are observation-only; they accumulate every decision."""
    adapter = _DummyAdapter(post_guards=[_deny_aws_guard, _allow_all_guard])
    ev = make_event(tool_name="bash", command=".aws/x")
    adapter._dispatch_post_tool_call(ev)
    sources = [d["source"] for d in adapter.decisions]
    assert "test:deny_aws" in sources
    assert "test:allow_all" in sources


@pytest.mark.parametrize("invalid", [
    {}, False, [], {"block": "false"}, {"block": False, "outcome": "unknown"},
    {"block": False, "outcome": "deny"}, {"block": True, "outcome": "allow"},
    {"block": False, "error": True},
])
def test_invalid_mandatory_decision_pauses_and_strict_output_blocks(invalid):
    def guard(_event):
        return invalid

    pause, _ = run_pre_tool_guards({}, [guard])
    assert pause["block"] is True and pause["outcome"] == "ask"
    denied, _ = run_guard_chain([guard], {}, failure_policy="block")
    assert denied["block"] is True and denied["outcome"] == "deny"


def test_guard_timeout_does_not_publish_late_mutation_and_bounds_capacity(monkeypatch):
    monkeypatch.setattr(base, "_GUARD_SLOTS", BoundedSemaphore(1))
    release, finished = Event(), Event()
    event = {"content": "original", "params": {"result": "original"}}
    calls = []

    def slow_guard(snapshot):
        try:
            release.wait(5)
            snapshot["content"] = "late"
            snapshot["params"]["result"] = "late"
            return {"block": False}
        finally:
            finished.set()

    try:
        blocked, _ = run_guard_chain([slow_guard], event, failure_policy="block", timeout_s=0.01)
        assert blocked["evidence"]["failure"] == "TimeoutError"
        capacity_block, _ = run_pre_tool_guards(
            {}, [lambda _event: calls.append(True)], timeout_s=0.01,
        )
        assert capacity_block["block"] is True
        assert capacity_block["evidence"]["failure"] == "TimeoutError"
        assert calls == []
    finally:
        release.set()
        assert finished.wait(2)
    assert event == {"content": "original", "params": {"result": "original"}}


def test_timed_guards_keep_context_and_pinned_policy_and_shared_analysis(monkeypatch):
    command_context = import_module("clawkeeper_core.guards.command_context")
    request = ContextVar("test_guard_request", default="missing")
    token = request.set("trusted-request")
    old_snapshot = learned_rules.current_snapshot()
    replacement = learned_rules.RuleSnapshot("changed-during-chain", ())
    observations, analyses = [], []
    analyze = command_context.analyze_requests

    def counted(requests):
        analyses.append(requests)
        return analyze(requests)

    monkeypatch.setattr(command_context, "analyze_requests", counted)

    def first(event):
        execution.analyze_event(event)
        monkeypatch.setattr(learned_rules, "_snapshot", replacement)

    def second(event):
        execution.analyze_event(event)
        with learned_rules.pin_snapshot() as snapshot:
            observations.append((request.get(), snapshot))
        return {"block": False}

    try:
        block, _ = run_pre_tool_guards(
            make_event(tool_name="terminal", command="echo hello"), [first, second], timeout_s=1,
        )
    finally:
        request.reset(token)
    assert block is None
    assert observations == [("trusted-request", old_snapshot)]
    assert len(analyses) == 1


def test_timed_invalid_mutation_and_awaitable_never_become_valid_findings():
    event = {"content": "safe"}

    def malformed(snapshot):
        snapshot["content"] = "untrusted replacement"
        return {"block": False, "outcome": "deny"}

    async def async_guard(_event):
        return {"block": False}

    invalid, _ = run_guard_chain([malformed], event, failure_policy="block", timeout_s=1)
    asynchronous, _ = run_pre_tool_guards({}, [async_guard], timeout_s=1)
    assert invalid["block"] is True and asynchronous["block"] is True
    assert event["content"] == "safe"


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_guard_deadline_configuration_must_be_finite_and_positive(timeout):
    with pytest.raises(ValueError, match="finite and positive"):
        run_pre_tool_guards({}, [], timeout_s=timeout)


def test_make_event_binds_identity_outside_untrusted_parameters():
    event = make_event(
        tool_name="read", task_id="task", run_id="run", agent_id="agent",
        session_id="session", tool_call_id="call", params={"agent_id": "spoofed"},
    )
    assert {key: event[key] for key in ("task_id", "run_id", "agent_id", "session_id", "tool_call_id")} == {
        "task_id": "task", "run_id": "run", "agent_id": "agent",
        "session_id": "session", "tool_call_id": "call",
    }
