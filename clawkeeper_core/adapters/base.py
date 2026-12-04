"""Agent-agnostic adapter base class.

A *guard* is a callable that takes a `dict` event (the same shape that
`guard_execution`, `guard_before_tool_call`, and the Judge already consume)
and returns a decision dict, or `None` to abstain.

An *adapter* knows how to:
  1. translate a host's native callbacks (Hermes `tool_start_callback`,
     OpenClaw watcher WebSocket message, Claude Code hook payload, MCP
     `tools/call` request, LangGraph middleware event, …) into the
     standard event dict;
  2. dispatch that event through a chain of guards;
  3. translate the resulting decision back into the host's native
     accept/deny vocabulary (Hermes's `"once"`/`"deny"` strings,
     OpenClaw's `continue`/`stop`, MCP's `isError`, …).

The decision dict shape (compatible with existing CK code):

    {
        "block": bool,                  # True if the guard wants to stop the call
        "outcome": "allow"|"deny"|"ask",
        "source": str,                  # which guard / rule
        "severity": "low"|"medium"|"high"|"critical"|"hardline",
        "reason": str,
        "evidence": dict,
    }

`None` from a guard means "no opinion — let the next one decide".
"""

from __future__ import annotations

import copy
import inspect
import math
import queue
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from contextvars import copy_context
from typing import Any

from clawkeeper_core.execution import analysis_scope
from clawkeeper_core.guards.exec_gate import guard_execution
from clawkeeper_core.guards.path_guard import guard_before_tool_call
from clawkeeper_core.guards.script_body_scan import script_body_scan_guard
from clawkeeper_core.guards.url_safety import url_safety_guard
from clawkeeper_core.learned_rules import pin_snapshot

GuardEvent = dict[str, Any]
GuardDecision = dict[str, Any]
GuardCallable = Callable[[GuardEvent], GuardDecision | None]
_GUARD_SLOTS = threading.BoundedSemaphore(16)

DEFAULT_PRE_TOOL_GUARDS: tuple[GuardCallable, ...] = (
    guard_execution, guard_before_tool_call, url_safety_guard, script_body_scan_guard,
)


def make_event(
    *,
    tool_name: str,
    command: str = "",
    params: dict | None = None,
    content: str = "",
    description: str = "",
    session_id: str | None = None,
    task_id: str | None = None,
    run_id: str | None = None,
    agent_id: str | None = None,
    tool_call_id: str | None = None,
    direction: str = "pre_tool_call",  # "pre_tool_call" | "post_tool_call" | "return_content"
) -> GuardEvent:
    """Build the standard event dict the guards consume.

    `direction` lets guards opt in/out of phases.  Pre-tool-call guards
    (exec_gate, path_guard) inspect upcoming actions; post-tool-call and
    return-content guards (credential_redact, return_content_scan) inspect
    things the host already produced.
    """
    base: GuardEvent = {
        "toolName": tool_name,
        "direction": direction,
        "params": {"command": command, "description": description, **(params or {})},
    }
    if content:
        base["content"] = content
    if session_id is not None:
        base["session_id"] = session_id
    for key, value in (("task_id", task_id), ("run_id", run_id),
                       ("agent_id", agent_id), ("tool_call_id", tool_call_id)):
        if value is not None:
            base[key] = value
    return base


def run_guard_chain(
    guards: list[GuardCallable],
    event: GuardEvent,
    *,
    stop_on_block: bool = True,
    failure_policy: str = "allow",
    timeout_s: float | None = None,
) -> tuple[GuardDecision | None, list[GuardDecision]]:
    """Walk a guard chain.

    Returns ``(first_blocking_decision_or_None, all_decisions_emitted)``.
    Observation keeps its historical fail-open default. Enforcement callers
    must use ``failure_policy="block"`` and set a finite ``timeout_s``.
    """
    if failure_policy not in {"allow", "block"}:
        raise ValueError("failure_policy must be 'allow' or 'block'")
    _validate_timeout(timeout_s)
    with pin_snapshot(), analysis_scope():
        return _run_guard_chain(
            guards, event, stop_on_block=stop_on_block,
            failure_policy=failure_policy, timeout_s=timeout_s,
        )


def _run_guard_chain(guards, event, *, stop_on_block, failure_policy, timeout_s):
    seen: list[GuardDecision] = []
    blocking: GuardDecision | None = None
    for guard in guards:
        try:
            d = _invoke_guard(guard, event, timeout_s)
        except Exception as exc:
            d = _guard_failure(guard, exc, "deny" if failure_policy == "block" else "allow")
        if d is None:
            continue
        seen.append(d)
        if d.get("block") and blocking is None:
            blocking = d
            if stop_on_block:
                break
    return blocking, seen


def _validate_timeout(timeout_s: float | None) -> None:
    if timeout_s is not None and (not math.isfinite(timeout_s) or timeout_s <= 0):
        raise ValueError("timeout_s must be finite and positive")


def _normalize_guard_decision(finding: Any) -> GuardDecision | None:
    if finding is None:
        return None
    if inspect.isawaitable(finding):
        close = getattr(finding, "close", None)
        if close is not None:
            close()
        raise TypeError("synchronous guard returned an awaitable")
    if not isinstance(finding, dict) or not isinstance(finding.get("block"), bool):
        raise ValueError("invalid guard decision")
    outcome = finding.get("outcome", "deny" if finding["block"] else "allow")
    if (outcome not in {"allow", "deny", "ask"}
            or finding["block"] != (outcome != "allow")
            or (not finding["block"] and finding.get("error"))):
        raise ValueError("invalid guard decision")
    return {**finding, "outcome": outcome}


def _invoke_guard(guard: GuardCallable, event: GuardEvent, timeout_s: float | None):
    """Bound waiting, not arbitrary Python execution or trusted guard side effects.

    At most 16 timed guard workers may remain alive. A timed-out worker retains
    its slot until it returns; later calls fail closed if capacity is exhausted.
    Only a valid, timely result may publish changes to the caller's event.
    Context propagation retains the chain's pinned policy and analysis scope.
    """
    if timeout_s is None:
        return _normalize_guard_decision(guard(event))
    guard_event = copy.deepcopy(event)
    context = copy_context()
    slots = _GUARD_SLOTS
    if not slots.acquire(blocking=False):
        raise TimeoutError("guard execution capacity exhausted")
    results: queue.Queue = queue.Queue(maxsize=1)

    def invoke():
        try:
            result = context.run(guard, guard_event)
            results.put((True, _normalize_guard_decision(result)))
        except Exception as exc:
            results.put((False, exc))
        finally:
            slots.release()

    worker = threading.Thread(target=invoke, name="clawkeeper-guard", daemon=True)
    try:
        worker.start()
    except Exception:
        slots.release()
        raise
    try:
        succeeded, result = results.get(timeout=timeout_s)
    except queue.Empty as exc:
        raise TimeoutError("guard check timed out") from exc
    if not succeeded:
        raise result
    event.clear()
    event.update(guard_event)
    return result


def _guard_failure(guard: GuardCallable, exc: Exception, outcome: str) -> GuardDecision:
    return {
        "block": outcome != "allow", "outcome": outcome,
        "source": getattr(guard, "__name__", "unknown_guard"),
        "severity": "low" if outcome == "allow" else "high",
        "reason": "The guard could not complete the check.",
        "evidence": {"failure": type(exc).__name__},
    }


def _check_pre_tool_guard(
    guard: GuardCallable, event: GuardEvent, *, timeout_s: float | None = None,
) -> GuardDecision | None:
    source = getattr(guard, "__name__", "unknown_guard")
    try:
        finding = _invoke_guard(guard, event, timeout_s)
    except Exception as exc:
        return _guard_failure(guard, exc, "ask")
    if finding is None:
        return None
    if finding["block"] and not finding.get("source"):
        return {**finding, "source": source}
    return finding


def run_pre_tool_guards(
    event: GuardEvent, guards: Sequence[GuardCallable] = DEFAULT_PRE_TOOL_GUARDS,
    *, timeout_s: float | None = None,
) -> tuple[GuardDecision | None, list[GuardDecision]]:
    """Apply the pre-execution checks, preserving a deny over a request for review."""
    _validate_timeout(timeout_s)
    findings = []
    review = None
    with pin_snapshot(), analysis_scope():
        for guard in guards:
            finding = _check_pre_tool_guard(guard, event, timeout_s=timeout_s)
            if finding is None:
                continue
            findings.append(finding)
            if finding["block"]:
                if finding.get("outcome") != "ask":
                    return finding, findings
                if review is None:
                    review = finding
    return review, findings


class BaseAdapter(ABC):
    """Abstract adapter — every per-host integration subclasses this.

    Subclasses MUST implement `install(host)` / `uninstall()`.  They
    typically wire host-specific callbacks to call `_dispatch_pre_tool_call`
    or `_dispatch_return_content` on themselves.
    """

    def __init__(
        self,
        *,
        guards: list[GuardCallable] | None = None,
        post_guards: list[GuardCallable] | None = None,
        return_content_guards: list[GuardCallable] | None = None,
    ):
        self.pre_guards: list[GuardCallable] = list(guards or [])
        self.post_guards: list[GuardCallable] = list(post_guards or [])
        self.return_content_guards: list[GuardCallable] = list(return_content_guards or [])
        self._decision_log: list[GuardDecision] = []

    @abstractmethod
    def install(self, host: Any) -> None:
        """Wire into the host's native callback system."""

    @abstractmethod
    def uninstall(self) -> None:
        """Detach from the host (idempotent)."""

    # ─── Dispatch entrypoints — host adapters call these from their bound callbacks ───

    def _dispatch_pre_tool_call(self, event: GuardEvent) -> GuardDecision | None:
        blocking, decisions = run_pre_tool_guards(event, self.pre_guards)
        self._decision_log.extend(decisions)
        return blocking

    def _dispatch_post_tool_call(self, event: GuardEvent) -> None:
        _blocking, decisions = run_guard_chain(self.post_guards, event, stop_on_block=False)
        self._decision_log.extend(decisions)

    def _dispatch_return_content(self, event: GuardEvent) -> GuardDecision | None:
        blocking, decisions = run_guard_chain(self.return_content_guards, event, stop_on_block=True)
        self._decision_log.extend(decisions)
        return blocking

    # ─── Introspection ───

    @property
    def decisions(self) -> list[GuardDecision]:
        return list(self._decision_log)

    def clear_decisions(self) -> None:
        self._decision_log.clear()
