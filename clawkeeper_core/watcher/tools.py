"""Data-gathering helpers used by the Watcher.

These are NOT smolagents `@tool`s in the multi-step-agent sense — they're
synchronous helpers the Watcher calls before issuing its single LLM call.
A future revision may upgrade to a multi-step ToolCallingAgent that uses
these as actual tools the LLM can invoke; for now we collect data eagerly
and feed it into one structured prompt.
"""

from __future__ import annotations

import math
from collections import deque
from threading import RLock
from typing import Any

from clawkeeper_core.adapters.base import DEFAULT_PRE_TOOL_GUARDS, make_event, run_guard_chain
from clawkeeper_core.guards.credential_redact import credential_redact_guard  # noqa: F401
from clawkeeper_core.guards.return_content_scan import return_content_scan_guard  # noqa: F401

# ── Per-session call history ───────────────────────────────────────────────


class SessionHistory:
    """Bounded, observational history partitioned by session/task/run/agent.

    Evaluation records proposals, never execution. Optional local host receipts
    are deduplicated within the retained history window. This is not the durable
    EventStore and must not be used as authenticated recovery evidence. HTTP
    callers supply correlation metadata only; they do not authenticate identity.
    """

    def __init__(self, *, max_per_session: int = 50, max_sessions: int = 1000):
        self._max_per = max_per_session
        self._max_sessions = max_sessions
        if max_per_session < 1 or max_sessions < 1:
            raise ValueError("history bounds must be positive")
        self._calls: dict[tuple, deque[dict]] = {}
        self._intents: dict[tuple, str] = {}
        self._lock = RLock()

    def _ensure_scope(self, key: tuple) -> None:
        if key not in self._calls:
            if len(self._calls) >= self._max_sessions:
                oldest = next(iter(self._calls))
                self._calls.pop(oldest, None)
                self._intents.pop(oldest, None)
            self._calls[key] = deque(maxlen=self._max_per)

    def remember_call(
        self, session_id: str, tool_name: str, args: dict | None, *,
        phase: str = "proposed", decision: str | None = None,
        task_id: str | None = None, run_id: str | None = None,
        agent_id: str | None = None, tool_call_id: str | None = None,
    ) -> None:
        if phase not in {"proposed", "denied"}:
            raise ValueError("evaluation history records only proposed or denied calls")
        cmd = ""
        if isinstance(args, dict):
            cmd = str(args.get("command") or args.get("url") or args)
        key = (session_id, task_id, run_id, agent_id)
        with self._lock:
            self._ensure_scope(key)
            self._calls[key].append({
                "session_id": session_id, "task_id": task_id, "run_id": run_id,
                "agent_id": agent_id, "tool_call_id": tool_call_id,
                "tool_name": tool_name, "command": cmd[:500], "phase": phase,
                "decision": decision, "observation": "evaluation",
            })

    def record_execution(
        self, session_id: str, tool_name: str, *, phase: str, tool_call_id: str,
        task_id: str, run_id: str, agent_id: str, result_ref: str | None = None,
    ) -> bool:
        """Record a local host observation; no HTTP execution-receipt API exists.

        Returns False for an identical retained receipt. Conflicting duplicates
        raise rather than silently rewriting observed results. The caller must
        bind these fields from the host, not from an agent's message body.
        """
        if phase not in {"started", "completed", "failed"}:
            raise ValueError("invalid execution phase")
        if any(not isinstance(v, str) or not v for v in (
            session_id, task_id, run_id, agent_id, tool_call_id, tool_name,
        )):
            raise ValueError("local execution receipts require all host identity fields")
        key = (session_id, task_id, run_id, agent_id)
        row = {
            "session_id": session_id, "task_id": task_id, "run_id": run_id,
            "agent_id": agent_id, "tool_call_id": tool_call_id,
            "tool_name": tool_name, "phase": phase, "result_ref": result_ref,
            "observation": "local_host",
        }
        with self._lock:
            self._ensure_scope(key)
            for previous in self._calls[key]:
                if (previous.get("tool_call_id"), previous["phase"]) == (tool_call_id, phase):
                    if previous != row:
                        raise ValueError("conflicting execution receipt")
                    return False
            self._calls[key].append(row)
        return True

    def set_intent(
        self, session_id: str, intent: str, *, task_id: str | None = None,
        run_id: str | None = None, agent_id: str | None = None,
    ) -> None:
        key = (session_id, task_id, run_id, agent_id)
        with self._lock:
            self._ensure_scope(key)
            self._intents[key] = intent

    def recent_calls(
        self, session_id: str, n: int = 10, *, task_id: str | None = None,
        run_id: str | None = None, agent_id: str | None = None,
    ) -> list[dict]:
        with self._lock:
            calls = self._calls.get((session_id, task_id, run_id, agent_id), ())
            return [dict(row) for row in list(calls)[-n:]] if n > 0 else []

    def stated_intent(
        self, session_id: str, *, task_id: str | None = None,
        run_id: str | None = None, agent_id: str | None = None,
    ) -> str:
        with self._lock:
            return self._intents.get((session_id, task_id, run_id, agent_id), "")

    def sessions(self) -> list[dict]:
        with self._lock:
            return [{
                "id": key[0], "task_id": key[1], "run_id": key[2], "agent_id": key[3],
                "calls": len(calls), "intent": self._intents.get(key, "")[:200],
            } for key, calls in self._calls.items()]


# Module-level singleton used by the daemon.  Swappable for tests.
HISTORY = SessionHistory()


# ── Run deterministic guards and collect their findings ────────────────────


_PRE_TOOL_GUARDS = DEFAULT_PRE_TOOL_GUARDS


def classify_finding(decision: Any) -> str:  # noqa: PLR0911 -- explicit guard result categories
    """Classify guard output without conflating a normal return with a hit."""
    if decision is None:
        return "clean"
    if not isinstance(decision, dict) or not isinstance(decision.get("block"), bool):
        return "error"
    for field in ("outcome", "source", "severity", "reason", "matched"):
        if field in decision and decision[field] is not None and not isinstance(decision[field], str):
            return "error"
    if "signals" in decision and not isinstance(decision["signals"], list):
        return "error"
    if "evidence" in decision and not isinstance(decision["evidence"], dict):
        return "error"
    if ("error" in decision or str(decision.get("source", "")).endswith(":error")
            or "failure" in decision.get("evidence", {})):
        return "error"
    if decision.get("outcome") not in (None, "allow", "ask", "deny"):
        return "error"
    if decision["block"]:
        return "block"
    if decision.get("outcome") in ("ask", "deny") or any(
        decision.get(k) for k in ("matched", "signals", "evidence", "reason")
    ):
        return "finding"
    return "clean"


def gather_deterministic_findings(
    *, tool_name: str, args: dict | None, timeout_s: float = 2.0,
    session_id: str | None = None, task_id: str | None = None,
    run_id: str | None = None, agent_id: str | None = None,
    tool_call_id: str | None = None,
) -> list[dict]:
    """Run the deterministic pre-tool-call guards and return their findings.

    Findings are dicts in the standard guard-decision shape. Empty list = clean.
    """
    if timeout_s is None or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("guard timeout_s must be finite and positive")
    event = make_event(
        tool_name=tool_name,
        command=args if isinstance(args, str) else "",
        params=args if isinstance(args, dict) else {},
        direction="pre_tool_call",
        session_id=session_id, task_id=task_id, run_id=run_id,
        agent_id=agent_id, tool_call_id=tool_call_id,
    )
    _, findings = run_guard_chain(
        list(_PRE_TOOL_GUARDS), event, stop_on_block=False,
        failure_policy="block", timeout_s=timeout_s,
    )
    out: list[dict] = []
    for finding in findings:
        kind = classify_finding(finding)
        if kind == "clean":
            continue
        d = dict(finding)
        d.setdefault("source", "unknown_guard")
        if kind == "error":
            d.setdefault("error", "invalid guard return structure")
            d["block"] = True
            d["outcome"] = "ask"
            for field in ("source", "severity", "reason"):
                if not isinstance(d.get(field), str):
                    d.pop(field, None)
            d.setdefault("source", "unknown_guard")
            d.setdefault("reason", "guard evaluation failed")
        d["finding_kind"] = kind
        out.append(d)
    return out
