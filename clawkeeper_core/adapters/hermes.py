"""Hermes Agent adapter — wires ClawKeeper into NousResearch/hermes-agent.

Two interception surfaces (both are documented Hermes integration points,
no host internals patched for behaviour):

1.  `tools.terminal_tool.set_approval_callback(cb)` and
    `tools.computer_use.tool.set_approval_callback(cb)` — Hermes calls
    these when it needs approval. ClawKeeper can refuse the call before
    delegating to the host's existing approval callback.

2.  The `pre_tool_call` hook runs the blocking guard chain for tool calls.
    The `tool_start_callback` and `tool_complete_callback` observe calls and
    results for decision logs and profiling.

`install(judge, agent)` registers both. Hermes does not need any patches.

If no host approval callback is registered, Hermes handles approval itself.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from functools import wraps
from threading import Lock
from typing import TYPE_CHECKING, Any, Literal

from clawkeeper_core.adapters.base import (
    DEFAULT_PRE_TOOL_GUARDS,
    GuardCallable,
    make_event,
    run_guard_chain,
    run_pre_tool_guards,
)
from clawkeeper_core.guards.credential_redact import credential_redact_guard
from clawkeeper_core.guards.return_content_scan import return_content_scan_guard
from clawkeeper_core.judge import Judge
from clawkeeper_core.learned_rules import pin_snapshot
from clawkeeper_core.schemas import AgentEvent

_GUARD_TIMEOUT_S = 2.0
_MAX_PENDING_CALLS = 1024

if TYPE_CHECKING:
    from run_agent import AIAgent  # noqa: F401

    from clawkeeper_core.watcher.client import WatcherClient

# Backwards-compat alias kept so consumers that imported this constant directly
# don't break.
_HERMES_RETURN_FOR_OUTCOME: dict = {}
try:
    from clawkeeper_core.schemas import Outcome, Scope
    _HERMES_RETURN_FOR_OUTCOME = {
        Outcome.ALLOW: {
            Scope.ONCE.value: "once",
            Scope.SESSION.value: "session",
            Scope.ALWAYS.value: "always",
        },
        Outcome.ASK: {Scope.ONCE.value: "deny", Scope.SESSION.value: "deny", Scope.ALWAYS.value: "deny"},
        Outcome.DENY: {Scope.ONCE.value: "deny", Scope.SESSION.value: "deny", Scope.ALWAYS.value: "deny"},
    }
except ImportError:
    pass


# ─── Blocking exception (raised from tool_start when a guard wants to stop) ──


class ClawKeeperBlock(Exception):
    """Legacy exception type; observer exceptions do not enforce tool blocking."""

    def __init__(self, decision: dict):
        self.decision = decision
        super().__init__(decision.get("reason", "blocked by ClawKeeper"))


# ─── Default proactive guard chains ────────────────────────────────────────


def _default_post_guards() -> list[GuardCallable]:
    """Post-execution observers — scan tool results before the LLM consumes them.

    These are observation-and-log only on the Hermes side (we can't mutate the
    tool result that Hermes passes back to the LLM through `tool_complete_callback`).
    On the MCP gateway adapter, the same guards block at the result boundary.
    """
    return [
        return_content_scan_guard,
        credential_redact_guard,
    ]


# ─── Public API: install ────────────────────────────────────────────────────


def install(
    judge: Judge,
    agent: "AIAgent",
    *,
    pre_guards: list[GuardCallable] | None = None,
    post_guards: list[GuardCallable] | None = None,
    watcher_url: str | None = None,
) -> None:
    """Wire a Judge + a chain of guards into a constructed AIAgent.

    Call after `AIAgent(...)`, before `agent.run(...)`.

    `pre_guards` is the proactive chain enforced by `pre_tool_call`.
    `tool_start_callback` also observes it. Defaults to the standard CK guard set.

    `post_guards` is run on every tool result via `tool_complete_callback`
    (observation only on Hermes — see module docstring).

    Both default chains are conservative: passing your own list lets a
    deployment opt in/out per guard.
    """
    pre = pre_guards if pre_guards is not None else list(DEFAULT_PRE_TOOL_GUARDS)
    post = post_guards if post_guards is not None else _default_post_guards()
    get_client = _lazy_watcher_client(watcher_url) if watcher_url else None

    # 1) Approval-callback path (Hermes-flagged commands → Judge decides).
    import tools.terminal_tool as terminal_tool
    from tools.computer_use import tool as computer_use_tool

    # Hosts with request_tool_approval share the prompt across shell, file,
    # desktop and plugin actions. Only pre_tool_call receives the real arguments.
    try:
        from tools.approval import request_tool_approval
    except ImportError:
        request_tool_approval = None
    hook_installed = _register_pre_tool_call_hook(judge, agent, pre_guards=pre, get_client=get_client)
    shared_prompt = hook_installed and callable(request_tool_approval)

    def approval_cb(host_callback, command: str, description: str = "", **kwargs: Any) -> str:
        try:
            identity = _host_identity(agent, **kwargs)
        except ValueError:
            return "deny"
        if not shared_prompt:
            # Compatibility with hosts that only expose a command approval callback.
            event = make_event(tool_name="bash", command=command, description=description, **identity)
            blocking, _ = run_pre_tool_guards(event, timeout_s=_GUARD_TIMEOUT_S)
            if blocking is not None:
                _record_decision(agent, "deny", source=blocking["source"],
                                 reason=blocking.get("reason"), evidence=blocking.get("evidence", blocking))
                return "deny"

        # Build the Judge's forwarded-context payload.
        recent = _recent_messages(agent)
        forwarded_messages = [
            *(recent if isinstance(recent, list) else []),
            {"role": "tool", "toolName": "approval" if shared_prompt else "bash"},
        ]
        try:
            result = judge.evaluate({
                "mode": "local",
                "forwardedContext": {
                    "messages": forwarded_messages,
                    "metadata": {"sessionKey": getattr(agent, "session_id", None), **identity},
                },
                "requestId": identity.get("tool_call_id") or getattr(agent, "session_id", None),
            })
            js_decision = result.get("decision", "ask_user") if isinstance(result, dict) else "ask_user"
            hermes_string = host_callback(command, description, **kwargs) if js_decision == "continue" else "deny"
            if not isinstance(hermes_string, str) or hermes_string not in {"once", "session", "always", "deny"}:
                hermes_string = "deny"
        except Exception as exc:
            _record_decision(agent, "deny", source="approval:unavailable",
                             reason="Required approval check unavailable", identity=identity,
                             evidence={"error_type": type(exc).__name__})
            return "deny"
        _record_decision(agent, hermes_string, source="judge",
                         reason=result.get("stopReason") if isinstance(result, dict) else None,
                         evidence=result if isinstance(result, dict) else {}, identity=identity)
        return hermes_string

    def wrap_approval(existing):
        # Reinstallations replace our wrapper while keeping the underlying host callback.
        router = existing if isinstance(existing, _SessionApprovalRouter) else None
        host_callback = router.host if router else getattr(existing, "__dict__", {}).get("_clawkeeper_host_approval", existing)

        @wraps(host_callback)
        def evaluate(command: str, description: str = "", **kwargs: Any) -> str:
            return approval_cb(host_callback, command, description, **kwargs)

        guarded = _with_rule_sync(evaluate, get_client, agent, "deny")
        guarded._clawkeeper_host_approval = host_callback
        with _hook_registration_lock:
            router = router or _SessionApprovalRouter(host_callback)
            router.register(agent, guarded)
        return router

    terminal_approval = terminal_tool._get_approval_callback()
    if terminal_approval is not None:
        terminal_tool.set_approval_callback(wrap_approval(terminal_approval))
    computer_approval = computer_use_tool._approval_callback
    if computer_approval is not None:
        computer_use_tool.set_approval_callback(wrap_approval(computer_approval))

    # 2) Observation + proactive-guard hooks on the agent instance.
    _register_observers(judge, agent, pre_guards=pre, post_guards=post)


# ─── helpers ────────────────────────────────────────────────────────────────


def _record_decision(
    agent: Any,
    hermes_return: str,
    *,
    source: str,
    reason: Any = None,
    evidence: Any = None,
    identity: dict | None = None,
) -> None:
    log = getattr(agent, "_clawkeeper_decisions", None)
    if log is None:
        log = []
        try:
            agent._clawkeeper_decisions = log  # type: ignore[attr-defined]
        except AttributeError:
            return
    log.append({
        "ts": _now().isoformat(),
        "hermes_return": hermes_return,
        "source": source,
        "reason": reason,
        "evidence": evidence,
        "identity": dict(identity or {}),
    })


def _recent_messages(agent: Any, n: int = 20) -> list:
    history = getattr(agent, "conversation_history", None) or []
    return history[-n:]


def _user_text(content: Any) -> str:
    if isinstance(content, list):
        content = "\n".join(
            block["text"] for block in content
            if isinstance(block, dict) and block.get("type") == "text"
            and isinstance(block.get("text"), str)
        )
    return content.strip() if isinstance(content, str) else ""


def _stated_user_intent(agent: Any) -> str | None:
    """Read user turns in order, retaining the original task and later revisions.

    Use the full host-owned history rather than the Judge's recent-message
    window: long tool trajectories must not discard the original constraints.
    Assistant/tool text and non-text content blocks are not user authorization.
    """
    turns = []
    for message in getattr(agent, "conversation_history", None) or []:
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        text = _user_text(message.get("content"))
        if text:
            turns.append(text)
    return "\n\n".join(turns) or None


def _lazy_watcher_client(url: str) -> Callable[[], WatcherClient]:
    """Share one client across interceptors and retry construction after a failure."""
    client = None
    lock = Lock()

    def get_client() -> WatcherClient:
        nonlocal client
        with lock:
            if client is None:
                from clawkeeper_core.watcher.client import WatcherClient  # noqa: PLC0415

                client = WatcherClient(base_url=url, on_unavailable="ask")
            return client

    return get_client


def _with_rule_sync(callback, get_client, agent, blocked_result):
    if get_client is None:
        return callback

    # Hermes inspects the registered callback to filter optional hook metadata.
    @wraps(callback)
    def synchronized(*args, **kwargs):
        try:
            snapshot = get_client().sync_rules()
        except Exception:
            _record_decision(agent, "deny", source="watcher:rule_sync",
                             reason="Rule synchronization failed; ask operator", evidence={"decision": "ask"})
            return dict(blocked_result) if isinstance(blocked_result, dict) else blocked_result
        with pin_snapshot(snapshot):
            return callback(*args, **kwargs)

    return synchronized


def _same_agent_session(callback: Any, agent: Any) -> bool:
    owner = getattr(callback, "_clawkeeper_agent", None)
    return owner is agent or (
        owner is not None
        and str(getattr(owner, "session_id", "default")) == str(getattr(agent, "session_id", "default"))
        and getattr(owner, "agent_id", None) == getattr(agent, "agent_id", None)
    )


def _replace_session_hook(manager: Any, name: str, agent: Any, callback: Any = None) -> None:
    hooks = manager._hooks.setdefault(name, [])
    hooks[:] = [existing for existing in hooks if not _same_agent_session(existing, agent)]
    if callback is not None:
        callback._clawkeeper_agent = agent
        hooks.append(callback)


_hook_registration_lock = Lock()


def _host_identity(agent: Any, **metadata: Any) -> dict:
    """Bind IDs from the installed host, never tool arguments or message text.

    Legacy hosts may omit task/run/agent IDs. They remain absent rather than
    inventing a coordination identity or claiming authenticated remote origin.
    """
    identity = {}
    for key in ("session_id", "task_id", "run_id", "agent_id"):
        bound, supplied = getattr(agent, key, None), metadata.get(key)
        if bound and supplied and str(bound) != str(supplied):
            raise ValueError("host identity mismatch")
        value = bound or supplied
        if value:
            identity[key] = str(value)
    if metadata.get("tool_call_id"):
        identity["tool_call_id"] = str(metadata["tool_call_id"])
    return identity


def _remember_identity(agent: Any, identity: dict) -> None:
    call_id = identity.get("tool_call_id")
    if not call_id:
        return
    with _hook_registration_lock:
        calls = agent.__dict__.setdefault("_clawkeeper_call_identity", {})
        if call_id in calls and calls[call_id] != identity:
            raise ValueError("tool call ID reused with conflicting identity")
        if call_id not in calls and len(calls) >= _MAX_PENDING_CALLS:
            raise ValueError("pending call identity capacity exhausted")
        calls[call_id] = dict(identity)


def _observed_identity(agent: Any, tool_call_id: Any, metadata: dict, *, complete=False) -> dict:
    """Late callbacks retain the identity captured before execution."""
    with _hook_registration_lock:
        calls = getattr(agent, "_clawkeeper_call_identity", {})
        saved = calls.pop(str(tool_call_id), None) if complete else calls.get(str(tool_call_id))
    if saved is not None:
        return dict(saved)
    return _host_identity(agent, **{**metadata, "tool_call_id": tool_call_id})


class _SessionToolHook:
    """Route one Hermes broadcast to at most one installed ClawKeeper agent."""

    def __init__(self, callback):
        self.callbacks = (callback,)

    @classmethod
    def register(cls, hooks, agent, callback):
        callback._clawkeeper_agent = agent
        for router in hooks:
            if isinstance(router, cls):
                others = tuple(cb for cb in router.callbacks if not _same_agent_session(cb, agent))
                router.callbacks = (*others, callback)
                return
        hooks.append(cls(callback))

    def __call__(self, *, tool_name, args, session_id="", **metadata):
        callbacks = self.callbacks
        if session_id:
            callbacks = tuple(cb for cb in callbacks
                              if str(getattr(cb._clawkeeper_agent, "session_id", "default")) == str(session_id))
        if metadata.get("agent_id") and len(callbacks) > 1:
            callbacks = tuple(cb for cb in callbacks
                              if getattr(cb._clawkeeper_agent, "agent_id", None) == metadata["agent_id"])
            if not callbacks:
                return {"action": "block", "message": "[ClawKeeper] Agent identity does not match the registered session"}
        if not callbacks:
            return None
        if len(callbacks) > 1:
            return {"action": "block", "message": "[ClawKeeper] Ambiguous session; ask operator to specify the session ID"}
        return callbacks[0](tool_name=tool_name, args=args, session_id=session_id, **metadata)


class _SessionApprovalRouter:
    """A global approval callback cannot silently adopt the last agent's intent."""

    def __init__(self, host):
        self.host = host
        self.callbacks = ()

    def register(self, agent, callback):
        callback._clawkeeper_agent = agent
        self.callbacks = (*tuple(cb for cb in self.callbacks if not _same_agent_session(cb, agent)), callback)

    def __call__(self, command: str, description: str = "", **kwargs: Any) -> str:
        callbacks = self.callbacks
        for key in ("session_id", "agent_id"):
            if kwargs.get(key):
                callbacks = tuple(cb for cb in callbacks
                                  if str(getattr(cb._clawkeeper_agent, key, "")) == str(kwargs[key]))
        if len(callbacks) != 1:
            return "deny"
        return callbacks[0](command, description, **kwargs)


def _register_pre_tool_call_hook(judge, agent, *, pre_guards, get_client=None):

    """Register a Hermes plugin `pre_tool_call` hook that runs CK's guard chain.

    Returning {"action": "block", "message": ...} from this hook causes Hermes
    to skip tool execution and surface the message to the LLM as a tool error
    (the documented Hermes plugin API — `tools/approval.py::check_all_command_guards`
    is unrelated and not patched).
    """
    try:
        from hermes_cli.plugins import _ensure_plugins_discovered
    except ImportError:  # pragma: no cover
        return False
    manager = _ensure_plugins_discovered()

    # Hermes owns a process-global hook registry. Capture only this agent's
    # original user input, before model/tool output can change its meaning.
    # Keep it independently of Hermes's model-facing history/compression.
    intents: dict[str, list[str]] = {}
    session_key = str(getattr(agent, "session_id", "default"))

    def capture_user_intent(*, user_message, session_id="", **_kwargs):
        if not session_id or str(session_id) != str(getattr(agent, "session_id", "default")):
            return None
        text = _user_text(user_message)
        if text:
            key = str(session_id)
            if key not in intents:
                previous = _stated_user_intent(agent)
                intents[key] = [previous] if previous else []
            if not intents[key] or intents[key][-1] != text:
                intents[key].append(text)

    def ck_pre_tool_call(*, tool_name, args, task_id="", session_id="", tool_call_id="", run_id="", agent_id="", **_kwargs):
        try:
            identity = _host_identity(agent, task_id=task_id, run_id=run_id,
                                      agent_id=agent_id, tool_call_id=tool_call_id)
        except ValueError:
            return {"action": "block", "message": "[ClawKeeper] Conflicting host call identity"}
        event = make_event(
            tool_name=str(tool_name),
            command=args if isinstance(args, str) else "",
            params=args if isinstance(args, dict) else {},
            **identity,
            direction="pre_tool_call",
        )
        blocking, decisions = run_pre_tool_guards(event, pre_guards, timeout_s=_GUARD_TIMEOUT_S)
        for d in decisions:
            if d is None:
                continue
            _record_decision(
                agent,
                "deny" if d.get("block") else "once",
                source=d.get("source", "?"),
                reason=d.get("reason"),
                evidence=d.get("evidence"),
                identity=identity,
            )
        if blocking is not None:
            src = blocking.get("source", "?")
            reason = blocking.get("reason", "blocked")
            return {"action": "block", "message": f"[ClawKeeper:{src}] {reason}"}

        if get_client is not None:
            try:
                key = str(getattr(agent, "session_id", "default"))
                d = get_client().evaluate(
                    session_id=key,
                    tool_name=str(tool_name),
                    args=args if isinstance(args, dict) else {},
                    stated_intent="\n\n".join(intents[key]) if key in intents else _stated_user_intent(agent),
                    **{name: value for name, value in identity.items() if name != "session_id"},
                )
                if not isinstance(d, dict) or d.get("decision") not in {"allow", "ask", "deny"}:
                    raise ValueError("Watcher returned no valid decision")
                _record_decision(
                    agent,
                    "deny" if d.get("decision") in {"deny", "ask"} else "once",
                    source=f"watcher:{d.get('decision','?')}",
                    reason=d.get("reason"),
                    evidence=d,
                    identity=identity,
                )
                if d.get("decision") in {"deny", "ask"}:
                    return {
                        "action": "block",
                        "message": f"[ClawKeeper:watcher] {d.get('reason','blocked by Watcher')}",
                    }
            except Exception as exc:
                _record_decision(agent, "deny", source="watcher:unavailable",
                                 reason="Required Watcher check unavailable; ask operator",
                                 evidence={"error_type": type(exc).__name__}, identity=identity)
                return {"action": "block", "message": "[ClawKeeper:watcher] Required check unavailable; ask operator"}

        # Only accepted calls await execution callbacks. Denied proposals must
        # not consume the bounded correlation store for the life of a session.
        try:
            _remember_identity(agent, identity)
        except ValueError:
            return {"action": "block", "message": "[ClawKeeper] Conflicting or exhausted host call identity"}
        return None

    synchronized = _with_rule_sync(
        ck_pre_tool_call, get_client, agent,
        {"action": "block", "message": "[ClawKeeper:watcher] Rule synchronization failed; ask operator"},
    )

    with _hook_registration_lock:
        # Gateways can construct a fresh agent for each turn of the same session.
        # Hand over captured input and replace its old hooks instead of consulting
        # the Watcher once for every agent ever installed in that session.
        for callback in manager._hooks.get("pre_llm_call", []):
            if _same_agent_session(callback, agent):
                previous = getattr(callback, "_clawkeeper_intents", {})
                intents.update({
                    key: list(turns) for key, turns in previous.items()
                    if key == session_key or getattr(callback, "_clawkeeper_agent", None) is agent
                })

        capture_user_intent._clawkeeper_intents = intents
        _replace_session_hook(
            manager, "pre_llm_call", agent, capture_user_intent if get_client is not None else None
        )

        _SessionToolHook.register(manager._hooks.setdefault("pre_tool_call", []), agent, synchronized)
    return True


class _ToolObserver:
    def __init__(self, host: Callable[..., Any] | None, observe: Callable[..., None]) -> None:
        self.host = host
        self.observe: Callable[..., None] | None = observe

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        observe = self.observe
        if observe is not None:
            try:
                observe(*args, **kwargs)
            except Exception:
                logging.getLogger(__name__).exception("Hermes observation callback failed")
        if self.host is not None:
            return self.host(*args, **kwargs)
        return None


def _register_observers(
    judge: Judge,
    agent: Any,
    *,
    pre_guards: list[GuardCallable],
    post_guards: list[GuardCallable],
) -> None:
    """Wrap `tool_start_callback` / `tool_complete_callback` on the agent.

    Keep host callbacks when installing or replacing our observers.
    """
    def on_tool_start(*args: Any, **metadata: Any) -> None:
        if len(args) == 3:
            tool_call_id, name, tool_args = args
        elif len(args) == 2:
            tool_call_id, name, tool_args = None, args[0], args[1]
        elif not args and (metadata.get("tool_name") or metadata.get("name")):
            tool_call_id = metadata.get("tool_call_id")
            name = metadata.get("tool_name") or metadata["name"]
            tool_args = metadata.get("args", metadata.get("tool_args", {}))
        else:
            return
        tool_call_id = tool_call_id or metadata.get("tool_call_id")
        identity = _observed_identity(agent, tool_call_id, metadata)

        # Build the standard event the guards consume.
        event = make_event(
            tool_name=str(name),
            command=tool_args if isinstance(tool_args, str) else "",
            params=tool_args if isinstance(tool_args, dict) else {},
            **identity,
            direction="pre_tool_call",
        )

        # Proactive guard chain — closes scenario 07.a (Hermes regex missed
        # the heredoc, so approval_cb was never invoked; now we run the same
        # guards on every tool start).
        _, decisions = run_pre_tool_guards(event, pre_guards, timeout_s=_GUARD_TIMEOUT_S)
        for d in decisions:
            if d is None:
                continue
            _record_decision(
                agent,
                "deny" if d.get("block") else "once",
                source=d.get("source", "proactive_guard"),
                reason=d.get("reason"),
                evidence=d.get("evidence"),
                identity=identity,
            )

        # Existing observer event (for profiler / drift detector).
        _emit(judge, agent, "tool_start", {
            **identity,
            "phase": "started",
            "tool_call_id": tool_call_id,
            "name": name,
            "args_preview": _stringify(tool_args),
        })

        # NB: we do NOT raise here. Hermes wraps tool_start_callback in a
        # try/except that swallows exceptions; raising is purely advisory.
        # Real blocking happens in `_register_pre_tool_call_hook` below.

    def on_tool_complete(*args: Any, **metadata: Any) -> None:
        if len(args) == 4:
            tool_call_id, name, _tool_args, result = args
        elif len(args) == 3:
            tool_call_id, name, result = None, args[0], args[2]
        elif not args and (metadata.get("tool_name") or metadata.get("name")):
            tool_call_id = metadata.get("tool_call_id")
            name = metadata.get("tool_name") or metadata["name"]
            result = metadata.get("result")
        else:
            return
        tool_call_id = tool_call_id or metadata.get("tool_call_id")
        identity = _observed_identity(agent, tool_call_id, metadata, complete=True)

        # Build event for post-guards. Result text is what the LLM is about to see.
        event = make_event(
            tool_name=str(name),
            content=_stringify(result),
            params={"result": _stringify(result)},
            **identity,
            direction="post_tool_call",
        )
        # Post-guard chain is observation+log on Hermes (we can't mutate the
        # result inline). Decisions are still recorded for audit.
        _blocking, decisions = run_guard_chain(post_guards, event, stop_on_block=False,
                                               timeout_s=_GUARD_TIMEOUT_S)
        for d in decisions:
            if d is None:
                continue
            _record_decision(
                agent,
                "deny" if d.get("block") else "once",
                source=d.get("source", "post_guard"),
                reason=d.get("reason"),
                evidence=d.get("evidence"),
                identity=identity,
            )

        # Existing observer
        _emit(judge, agent, "tool_complete", {
            **identity,
            "phase": "completed",
            "task_success": None,
            "tool_call_id": tool_call_id,
            "name": name,
            "result_preview": _stringify(result)[:500],
        })

    installed = getattr(agent, "__dict__", {}).setdefault("_clawkeeper_observers", {})
    for name, observe in (("tool_start_callback", on_tool_start), ("tool_complete_callback", on_tool_complete)):
        host = getattr(agent, name)
        previous = installed.get(name)
        if previous is not None:
            # A host may still call the previous observer through its own wrapper.
            previous.observe = None
        if isinstance(host, _ToolObserver):
            host = host.host
        installed[name] = _ToolObserver(host, observe)
        setattr(agent, name, installed[name])


def _emit(
    judge: Judge, agent: Any, kind: Literal["tool_start", "tool_complete"], payload: dict[str, Any]
) -> None:
    try:
        update = getattr(getattr(judge, "profiler", None), "update", None)
        if not callable(update):
            return
        session_id = payload.get("session_id") or getattr(agent, "session_id", None)
        agent_id = payload.get("agent_id") or getattr(agent, "agent_id", None) or session_id
        if agent_id:
            update(AgentEvent(
                ts=_now(), agent_id=agent_id, session_id=session_id, kind=kind, payload=payload,
            ))
    except Exception:
        # Profiling is an observer. The host's own callback must still run.
        logging.getLogger(__name__).exception("Profiler failed to observe Hermes %s", kind)


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def _stringify(value: Any) -> str:
    try:
        return str(value)
    except Exception:
        return "<unprintable>"
