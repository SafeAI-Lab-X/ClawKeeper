"""Pydantic models — the type boundary between adapters and the core."""

from __future__ import annotations

import json
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# ── Primitives ──────────────────────────────────────────────────────────────


class Risk(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Outcome(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class Scope(str, Enum):
    ONCE = "once"
    SESSION = "session"
    ALWAYS = "always"


# ── Conversation primitives ────────────────────────────────────────────────


class Message(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_name: str | None = None
    tool_call_id: str | None = None
    raw: dict[str, Any] | None = None


class ToolCall(BaseModel):
    id: str | None = None
    name: str
    args: dict[str, Any] = Field(default_factory=dict)
    result: str | None = None
    error: str | None = None


# ── Judge I/O ──────────────────────────────────────────────────────────────


class JudgeContext(BaseModel):
    """Everything a judge needs to decide about ONE tool call.

    Adapters build this from their framework's payload.
    """

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    tool_args: dict[str, Any] = Field(default_factory=dict)
    messages: list[Message] = Field(default_factory=list)
    agent_id: str | None = None
    session_id: str | None = None
    workspace: Path | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class Signal(BaseModel):
    """One sub-detector's contribution to a decision."""

    source: str  # e.g. "risk.fingerprint", "drift.intent", "guards.path"
    risk: Risk
    note: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Outcome
    scope: Scope = Scope.ONCE
    risk: Risk
    reason: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    signals: list[Signal] = Field(default_factory=list)
    schema_version: int = 1

    @classmethod
    def from_legacy(cls, value: dict[str, Any]) -> Decision:
        """Convert the public Judge result, rejecting unknown decisions."""
        if not isinstance(value, dict):
            raise TypeError("legacy decision must be a dictionary")
        outcomes = {"continue": Outcome.ALLOW, "allow": Outcome.ALLOW,
                    "ask_user": Outcome.ASK, "ask": Outcome.ASK,
                    "stop": Outcome.DENY, "deny": Outcome.DENY}
        name = value.get("decision")
        if not isinstance(name, str) or name not in outcomes:
            raise ValueError("legacy decision has an unknown decision value")
        risk = value.get("riskLevel", "low")
        if not isinstance(risk, str) or risk not in {item.value for item in Risk}:
            risk = "medium"
        evidence = value.get("evidence", [])
        if not isinstance(evidence, dict):
            evidence = {"items": evidence if isinstance(evidence, list) else []}
        return cls(outcome=outcomes[name], risk=Risk(risk),
                   reason=str(value.get("summary") or value.get("stopReason") or ""),
                   evidence=evidence)


# ── Policy ─────────────────────────────────────────────────────────────────


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_risk_before_stop: Risk = Risk.CRITICAL
    require_user_confirmation_for: list[str] = Field(default_factory=list)
    auto_continue_allowed: bool = False
    max_tool_steps_without_user_turn: int = 3
    # Accepted in existing configuration, but no longer used by the Judge.
    treat_command_execution_as_high_risk: bool = False
    schema_version: int = 1


# ── Persisted records ──────────────────────────────────────────────────────


class DecisionRecord(BaseModel):
    """Append-only entry in DecisionMemory."""

    ts: datetime
    context: JudgeContext
    decision: Decision
    fingerprint: str  # stable id for ALWAYS_ALLOW/DENY lookups
    schema_version: int = 1


class AgentEvent(BaseModel):
    """Anything observable about agent behavior, fed to the profiler."""

    ts: datetime
    agent_id: str
    session_id: str | None = None
    kind: Literal["tool_start", "tool_complete", "llm_input", "llm_output", "message", "decision"]
    payload: dict[str, Any] = Field(default_factory=dict)


def judge_context_to_legacy(context: JudgeContext) -> dict[str, Any]:
    """Adapt typed context without claiming to execute the tool guard chain.

    Explicit host-bound identity takes precedence over arbitrary metadata.
    The caller remains responsible for obtaining these fields from its host.
    """
    messages = []
    for message in context.messages:
        item = message.model_dump(exclude_none=True)
        if "tool_name" in item:
            item["toolName"] = item.pop("tool_name")
        messages.append(item)
    messages.append({"role": "tool", "toolName": context.tool_name,
                     "raw": json.dumps(context.tool_args, ensure_ascii=False)})
    metadata = dict(context.metadata)
    for key, value in (("sessionKey", context.session_id), ("agentId", context.agent_id),
                       ("workspace", str(context.workspace) if context.workspace else None)):
        if value is not None:
            metadata[key] = value
    return {"mode": "local", "forwardedContext": {"messages": messages, "metadata": metadata}}
