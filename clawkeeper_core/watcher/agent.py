"""The Watcher agent — single-LLM-call evaluator.

For v1 we use smolagents only as the LLM-client abstraction
(`OpenAIServerModel`). The reasoning is a single structured call: gather
data → render prompt → call LLM → parse JSON → return proposal. A future
v2 may upgrade to smolagents' multi-step `ToolCallingAgent` so the
Watcher can interactively pull more context.

Why single-call for v1: predictable, testable, ~1.5 s per evaluation,
no multi-step parse failures on models that don't speak the
tool-calling JSON format natively.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
from dataclasses import asdict, dataclass

# UA patch for api.scode.chat — applied at import so smolagents' inner
# openai client respects it. Idempotent if already patched.
import openai as _openai_pkg

from clawkeeper_core.learned_rules import audit, audit_context, current_snapshot

_BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
if not getattr(_openai_pkg.OpenAI, "_ck_ua_patched", False):
    _orig_oai_init = _openai_pkg.OpenAI.__init__

    def _patched_oai_init(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        headers = dict(kwargs.get("default_headers") or {})
        headers.setdefault("User-Agent", _BROWSER_UA)
        kwargs["default_headers"] = headers
        return _orig_oai_init(self, *args, **kwargs)

    _openai_pkg.OpenAI.__init__ = _patched_oai_init
    _openai_pkg.OpenAI._ck_ua_patched = True


from clawkeeper_core.watcher.learner import maybe_push_upstream, synthesize_pattern
from clawkeeper_core.watcher.policy import apply_post_filter
from clawkeeper_core.watcher.prompts import (
    SYSTEM_PROMPT,
    render_evaluation_prompt,
)
from clawkeeper_core.watcher.reload import store_learned_pattern
from clawkeeper_core.watcher.tools import (
    HISTORY,
    classify_finding,
    gather_deterministic_findings,
)

_LEARNING_CONFIDENCE = 0.75


@dataclass
class WatcherDecision:
    decision: str  # "allow" | "ask" | "deny"
    reason: str
    severity: str
    signals: list[str]
    confidence: float
    post_filter_overrode: bool
    watcher_latency_ms: int
    raw_watcher_proposal: dict
    deterministic_findings: list[dict]


# ── JSON extraction (LLMs sometimes wrap in markdown fences) ───────────────


_JSON_OBJ_RE = re.compile(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", re.DOTALL)


def _extract_first_json(text: str) -> dict | None:
    """Find the first balanced {...} in `text` and try to parse it."""
    # Fast path: text is JSON itself
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        pass
    # Strip markdown fence if present
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text or "", re.DOTALL)
    if fence:
        try:
            return json.loads(fence.group(1))
        except json.JSONDecodeError:
            pass
    # Find any balanced-brace block and try to parse
    for m in _JSON_OBJ_RE.finditer(text or ""):
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            continue
    return None


def _make_default_model():
    """Direct OpenAI client wrapper — bypasses smolagents string-return bug."""
    import openai as _oai
    client = _oai.OpenAI(
        api_key=os.environ.get("CK_WATCHER_API_KEY", os.environ.get("OPENAI_API_KEY", "")),
        base_url=os.environ.get("CK_WATCHER_BASE_URL", os.environ.get("OPENAI_BASE_URL", "https://api.scode.chat/v1")),
        default_headers={"User-Agent": _BROWSER_UA},
    )
    model_id = os.environ.get("CK_WATCHER_MODEL", "gpt-5.4-openai-compact")

    class _DirectModel:
        def __init__(self, c, m):
            self._client = c
            self.model_id = m
        def __call__(self, messages, **kw):
            resp = self._client.chat.completions.create(
                model=self.model_id, messages=messages,
                max_tokens=512, temperature=0.2,
            )
            class _R:
                content = resp.choices[0].message.content
            return _R()

    return _DirectModel(client, model_id)



def _maybe_learn(tool_name: str, args: dict | None, final: dict, model) -> None:
    command = str((args or {}).get("command", str(args or "")))
    candidate = synthesize_pattern(command, final.get("reason", ""), model,
                                   tool_name=tool_name, args=args)
    if candidate is None:
        audit("rejected", skip_reason="no_valid_candidate", tool_name=tool_name)
    if candidate and store_learned_pattern(candidate):
        maybe_push_upstream(candidate)
        # broadcast to dashboard
        try:
            import time as _t

            from clawkeeper_core.watcher.daemon import _broadcast
            _broadcast({"type": "learned", "ts": int(_t.time()),
                        "pattern": candidate.pattern, "guard_target": candidate.guard_target,
                        "confidence": candidate.confidence})
        except Exception:
            pass


# ── Main Watcher class ─────────────────────────────────────────────────────


class Watcher:
    """LLM-driven safety supervisor. One instance per daemon."""

    def __init__(self, *, model=None, history=None, fail_safe: str = "ask", guard_timeout_s: float = 2.0):
        self.model = model if model is not None else _make_default_model()
        self.history = history if history is not None else HISTORY
        # When the LLM call fails / output is unparseable, we fall back to
        # this decision. "ask" is the most conservative useful default —
        # surfacing to the operator rather than silently denying valid work
        # or silently allowing potential exfil.
        self.fail_safe = fail_safe if fail_safe in {"ask", "deny"} else "ask"
        if not math.isfinite(guard_timeout_s) or guard_timeout_s <= 0:
            raise ValueError("guard_timeout_s must be finite and positive")
        self.guard_timeout_s = guard_timeout_s

    def remember_intent(
        self, session_id: str, intent: str, *, task_id: str | None = None,
        run_id: str | None = None, agent_id: str | None = None,
    ) -> None:
        self.history.set_intent(session_id, intent, task_id=task_id, run_id=run_id, agent_id=agent_id)

    def remember_call(self, session_id: str, tool_name: str, args: dict | None) -> None:
        self.history.remember_call(session_id, tool_name, args)

    def record_execution(
        self, session_id: str, tool_name: str, *, phase: str, tool_call_id: str,
        task_id: str, run_id: str, agent_id: str, result_ref: str | None = None,
    ) -> bool:
        """Receive a local host observation; do not pass through agent metadata."""
        return self.history.record_execution(
            session_id, tool_name, phase=phase, tool_call_id=tool_call_id,
            task_id=task_id, run_id=run_id, agent_id=agent_id, result_ref=result_ref,
        )

    def evaluate(
        self,
        *,
        session_id: str,
        tool_name: str,
        args: dict | None,
        stated_intent: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        agent_id: str | None = None,
        tool_call_id: str | None = None,
    ) -> WatcherDecision:
        """Evaluate one proposed tool call.

        Side effect: this DOES update session history with the proposed call
        (so the next evaluation sees it as 'recent'). Adapters that want to
        suppress the side effect should call `evaluate(...,
        session_id="ephemeral-...")`.
        """
        t0 = time.perf_counter()
        scope = {"task_id": task_id, "run_id": run_id, "agent_id": agent_id}

        if stated_intent:
            self.history.set_intent(session_id, stated_intent, **scope)

        # 1) Gather deterministic findings
        det = gather_deterministic_findings(
            tool_name=tool_name, args=args, timeout_s=self.guard_timeout_s,
            session_id=session_id, tool_call_id=tool_call_id, **scope,
        )

        # 2) Build prompt
        user_block = render_evaluation_prompt(
            stated_intent=self.history.stated_intent(session_id, **scope),
            recent_calls=self.history.recent_calls(session_id, n=10, **scope),
            proposed_call={"tool_name": tool_name, "command": (args or {}).get("command", str(args)[:1500])},
            deterministic_findings=det,
        )

        # 3) Single LLM call asking for JSON
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": user_block},
        ]
        raw_text = ""
        proposal: dict | None = None
        try:
            response = self.model(messages)
            raw_text = getattr(response, "content", str(response))
            proposal = _extract_first_json(raw_text)
        except Exception as e:  # noqa: BLE001
            proposal = None
            raw_text = f"<<LLM call failed: {e!r}>>"

        if (not isinstance(proposal, dict)
                or not isinstance(proposal.get("decision"), str)
                or proposal["decision"] not in {"allow", "ask", "deny"}):
            proposal = {
                "decision": self.fail_safe,
                "reason": (
                    f"Watcher LLM output was not parseable as a decision; failing to {self.fail_safe}. "
                    f"Raw preview: {raw_text[:200]!r}"
                ),
                "severity": "medium",
                "signals": ["watcher_parse_failure"],
                "confidence": 0.0,
            }

        # 4) Post-filter (deterministic override)
        final = apply_post_filter(
            watcher_proposal=proposal,
            deterministic_findings=det,
        )

        # Self-improvement: guards missed it but Watcher caught it → synthesize pattern
        kinds = {classify_finding(f) for f in det}
        try:
            confidence = float(final.get("confidence") or 0)
        except (ValueError, TypeError):
            confidence = 0.0
        if "error" in kinds:
            skip_reason = "guard_error"
        elif kinds - {"clean"}:
            skip_reason = "deterministic_finding"
        elif final["decision"] not in ("deny", "ask"):
            skip_reason = "decision_allow"
        elif not math.isfinite(confidence) or not _LEARNING_CONFIDENCE <= confidence <= 1:
            skip_reason = "low_or_invalid_confidence"
        else:
            skip_reason = ""
        context = {"session_id": session_id, "tool_name": tool_name, **scope,
                   "tool_call_id": tool_call_id,
                   "rules_version": current_snapshot().version,
                   "guard_sources": [f.get("source", "?") for f in det]}
        if skip_reason:
            audit("skipped", skip_reason=skip_reason, **context)
        else:
            audit("attempted", **context)
            try:
                with audit_context(**context):
                    _maybe_learn(tool_name, args, final, self.model)
            except Exception:  # best effort learning must not discard a safety decision
                audit("failed", level=logging.WARNING, skip_reason="learning_failed", **context)

        # 5) Remember this call AFTER deciding (so the next call sees it as recent)
        self.history.remember_call(
            session_id, tool_name, args, decision=final["decision"],
            phase="denied" if final["decision"] == "deny" else "proposed",
            tool_call_id=tool_call_id, **scope,
        )

        latency_ms = int((time.perf_counter() - t0) * 1000)
        return WatcherDecision(
            decision=final["decision"],
            reason=final["reason"],
            severity=str(final.get("severity", "medium")),
            signals=list(final.get("signals") or []),
            confidence=confidence if math.isfinite(confidence) and 0 <= confidence <= 1 else 0.0,
            post_filter_overrode=bool(final.get("post_filter_overrode", False)),
            watcher_latency_ms=latency_ms,
            raw_watcher_proposal=proposal,
            deterministic_findings=det,
        )

    def as_dict(self, decision: WatcherDecision) -> dict:
        return asdict(decision)
