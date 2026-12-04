"""Optional model-provider boundary for controlled collaboration experiments."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ProviderResponse:
    content: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None


class ModelProvider(Protocol):
    def complete(self, messages: Sequence[dict[str, str]]) -> ProviderResponse: ...


class FakeModelProvider:
    """Explicit deterministic test double. It never calls a model service."""

    def __init__(self, content: str, *, model: str = "fake-fixture"):
        self.content = content
        self.model = model
        self.calls: list[list[dict[str, str]]] = []

    def complete(self, messages: Sequence[dict[str, str]]) -> ProviderResponse:
        self.calls.append([dict(message) for message in messages])
        return ProviderResponse(self.content, self.model)


class OpenAICompatibleProvider:
    """Lazy OpenAI Chat Completions client for explicitly configured endpoints."""

    def __init__(
        self,
        *,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        client: Any = None,
    ):
        self.model = model or os.getenv("OPENAI_MODEL")
        self.base_url = base_url or os.getenv("OPENAI_BASE_URL")
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self._client = client
        if not self.model:
            raise ValueError("OPENAI_MODEL must identify the configured model")

    def complete(self, messages: Sequence[dict[str, str]]) -> ProviderResponse:
        if not self.api_key:
            raise ValueError("OPENAI_API_KEY is required for the configured provider")
        client = self._client
        if client is None:
            try:
                from openai import OpenAI  # noqa: PLC0415
            except ImportError as exc:
                raise RuntimeError("install the project's OpenAI dependency to use this provider") from exc
            client = OpenAI(api_key=self.api_key, base_url=self.base_url)
            self._client = client
        response = client.chat.completions.create(
            model=self.model,
            messages=[dict(message) for message in messages],
        )
        content = response.choices[0].message.content
        if not isinstance(content, str):
            raise ValueError("provider returned no text content")
        usage = response.usage
        return ProviderResponse(
            content=content,
            model=getattr(response, "model", self.model),
            input_tokens=getattr(usage, "prompt_tokens", None),
            output_tokens=getattr(usage, "completion_tokens", None),
        )
