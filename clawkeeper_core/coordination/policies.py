"""Small policy contracts shared by the trusted loop and optional providers.

Model publications and quality opinions are proposals; they confer no authority
and do not establish Keeper safety evidence or successful external side effects.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class ProviderProtocolError(RuntimeError):
    """A required provider step did not produce a usable bounded response."""


@dataclass(frozen=True)
class NodeContext:
    task_id: str
    run_id: str
    agent_id: str
    profile_description: str
    received_content: str
    history: tuple[str, ...] = ()
    available_tools: tuple[str, ...] = ()
    session_id: str | None = None
    generation: int = 0
    current_need: str = ""
    received_sender_id: str = ""
    profile_version: int = 0


@dataclass(frozen=True)
class SubscriptionRewrite:
    description: str


@dataclass(frozen=True)
class ToolRequest:
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Publication:
    need: str
    content: str
    tool_requests: tuple[ToolRequest, ...] = ()
    finished: bool = False


@dataclass(frozen=True)
class ProviderCall:
    operation: str
    provider_kind: str
    model: str
    is_real_model: bool
    latency_ms: float
    status: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    error_type: str | None = None
    task_id: str | None = None
    run_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    generation: int | None = None


class RAPSProvider(Protocol):
    calls: list[ProviderCall]

    def react(self, context: NodeContext) -> SubscriptionRewrite: ...

    def publish(self, context: NodeContext) -> Publication: ...

    def watchdog(self, context: NodeContext, publication: Publication) -> int | None: ...


class SemanticMatcher(Protocol):
    def score(self, content: str, profile_description: str) -> float: ...
