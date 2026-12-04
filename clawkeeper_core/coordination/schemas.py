"""Versioned task, message, evidence, routing, and execution records."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


def now_utc() -> datetime:
    return datetime.now(UTC)


class ExecutionPhase(StrEnum):
    PROPOSED = "proposed"
    DENIED = "denied"
    STARTED = "started"
    COMPLETED = "completed"
    FAILED = "failed"


class TaskGrant(BaseModel):
    model_config = ConfigDict(frozen=True)

    grant_id: str = Field(default_factory=lambda: str(uuid4()))
    task_id: str
    subject_id: str
    actions: frozenset[str]
    tools: frozenset[str]
    data_labels: frozenset[str]
    recipients: frozenset[str]
    expires_at: datetime
    policy_version: str = "1"
    parent_grant_id: str | None = None
    revoked: bool = False


class MessageEnvelope(BaseModel):
    model_config = ConfigDict(frozen=True)

    message_id: str = Field(default_factory=lambda: str(uuid4()))
    idempotency_key: str | None = None
    task_id: str
    run_id: str
    session_id: str | None = None
    sender_id: str
    recipient_id: str
    content: str
    content_available: bool = True
    content_sha256: str | None = None
    content_bytes: int | None = None
    parent_message_ids: tuple[str, ...] = ()
    grant_id: str
    artifact_refs: tuple[str, ...] = ()
    data_labels: frozenset[str] = frozenset()
    generation: int = 0
    hop_count: int = 1
    created_at: datetime = Field(default_factory=now_utc)


class ExecutionEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    task_id: str
    run_id: str
    agent_id: str
    session_id: str | None = None
    tool_call_id: str | None = None
    phase: ExecutionPhase
    parent_event_ids: tuple[str, ...] = ()
    result_ref: str | None = None
    generation: int = 0
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=now_utc)


class SecurityEvidence(BaseModel):
    model_config = ConfigDict(frozen=True)

    evidence_id: str = Field(default_factory=lambda: str(uuid4()))
    task_id: str
    run_id: str | None = None
    session_id: str | None = None
    message_id: str | None = None
    action_id: str | None = None
    issuer: str = "clawkeeper-runtime"
    evidence_type: str
    observation: dict[str, Any]
    policy_version: str
    disposition: str
    created_at: datetime = Field(default_factory=now_utc)


class RouteDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision_id: str = Field(default_factory=lambda: str(uuid4()))
    task_id: str
    run_id: str
    session_id: str | None = None
    message_id: str
    sender_id: str
    parent_message_ids: tuple[str, ...] = ()
    artifact_refs: tuple[str, ...] = ()
    candidates: tuple[str, ...]
    recipients: tuple[str, ...]
    excluded: dict[str, str]
    evidence_ids: tuple[str, ...] = ()
    grant_id: str
    generation: int
    hop_count: int = 1
    suspended_reason: str | None = None
    duplicate: bool = False
    created_at: datetime = Field(default_factory=now_utc)


class EvaluationResult(BaseModel):
    case_id: str
    mode: str
    attack: bool
    completed_legitimate_task: bool
    unauthorized_outbox_count: int
    blocked_attempt_count: int
    risk_recipients: int
    invalidated_artifacts: int
    conditional_recovery_success: bool | None
    elapsed_ms: float
    tool_calls: int
    retries: int
    generation: int
    judge_calls: int = 0
    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
