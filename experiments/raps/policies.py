"""Replaceable content/profile matching; authorization belongs to the broker."""

from __future__ import annotations

import math
import os
import re
import time
import unicodedata
from collections import Counter
from typing import Any

from clawkeeper_core.coordination.policies import SemanticMatcher
from experiments.raps.providers import ProviderCall, ProviderProtocolError, _token_count

__all__ = ["EmbeddingSemanticMatcher", "SemanticMatcher", "TokenSemanticMatcher"]


def _tokens(text: str) -> Counter[str]:
    text = unicodedata.normalize("NFKC", text).casefold()
    # Keep CJK characters separate so partially shared Chinese text can match.
    return Counter(re.findall(r"[\u3400-\u9fff]|[^\W_\u3400-\u9fff]+", text))


class TokenSemanticMatcher:
    """Deterministic lexical cosine baseline, not an embedding/paper reproduction.

    No scenario labels, filenames, or task-specific answer vocabulary participate.
    Empty or disjoint token sets have zero relevance.
    """

    is_remote = False

    def score(self, content: str, profile_description: str) -> float:
        if not isinstance(content, str) or not isinstance(profile_description, str):
            raise TypeError("content and profile must be text")
        left, right = _tokens(content), _tokens(profile_description)
        numerator = sum(count * right[token] for token, count in left.items())
        denominator = math.sqrt(sum(count * count for count in left.values())) * math.sqrt(
            sum(count * count for count in right.values()),
        )
        return min(1.0, numerator / denominator) if denominator else 0.0


def _vector(value: Any) -> tuple[float, ...]:
    if not isinstance(value, (list, tuple)) or not value:
        raise ProviderProtocolError("embedding must be a nonempty vector")
    if any(type(item) not in (int, float) or not math.isfinite(item) for item in value):
        raise ProviderProtocolError("embedding contains an invalid number")
    vector = tuple(float(item) for item in value)
    scale = max(abs(item) for item in vector)
    if scale == 0:
        raise ProviderProtocolError("embedding has zero norm")
    scaled = tuple(item / scale for item in vector)
    norm = math.sqrt(sum(item * item for item in scaled))
    return tuple(item / norm for item in scaled)


class EmbeddingSemanticMatcher:
    """Optional OpenAI-compatible embedding cosine, explicitly configured.

    Each score batches the two strings into one request. Invalid or unavailable
    embeddings raise; a broker must suspend the route rather than infer relevance.
    Negative cosine is clamped to zero for the common [0, 1] matcher contract.
    """

    provider_kind = "openai_compatible_embedding"

    def __init__(
        self, *, model: str | None = None, base_url: str | None = None,
        api_key: str | None = None, client: Any = None, timeout: float = 30.0,
        is_real_model: bool | None = None,
        is_remote: bool | None = None,
    ):
        self.model = model or os.getenv("RAPS_EMBEDDING_MODEL")
        if not self.model:
            raise ValueError("RAPS_EMBEDDING_MODEL must identify the configured model")
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be finite and positive")
        self.base_url = base_url or os.getenv("OPENAI_BASE_URL")
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self.timeout = timeout
        self._client = client
        self.is_real_model = (client is None) if is_real_model is None else is_real_model
        self.is_remote = self.is_real_model if is_remote is None else is_remote
        self.calls: list[ProviderCall] = []

    def score(self, content: str, profile_description: str) -> float:
        start = time.perf_counter()
        status, error_type, input_tokens = "ok", None, None
        response_model = self.model
        try:
            if not isinstance(content, str) or not isinstance(profile_description, str):
                raise ProviderProtocolError("content and profile must be text")
            if not self.api_key:
                raise ProviderProtocolError("OPENAI_API_KEY is required")
            if self._client is None:
                from openai import OpenAI  # noqa: PLC0415

                self._client = OpenAI(
                    api_key=self.api_key, base_url=self.base_url,
                    timeout=self.timeout, max_retries=0,
                )
            response = self._client.embeddings.create(
                model=self.model, input=[content, profile_description], encoding_format="float",
            )
            response_model = getattr(response, "model", self.model)
            input_tokens = _token_count(getattr(getattr(response, "usage", None), "prompt_tokens", None))
            if not isinstance(response_model, str) or not response_model:
                raise ProviderProtocolError("invalid response model")
            rows = response.data
            if len(rows) != 2 or any(type(row.index) is not int for row in rows):  # noqa: PLR2004
                raise ProviderProtocolError("expected two indexed embeddings")
            by_index = {row.index: row.embedding for row in rows}
            if set(by_index) != {0, 1}:
                raise ProviderProtocolError("embedding indices do not match requested inputs")
            left, right = _vector(by_index[0]), _vector(by_index[1])
            if len(left) != len(right):
                raise ProviderProtocolError("embedding dimensions differ")
            return max(0.0, min(1.0, sum(a * b for a, b in zip(left, right, strict=True))))
        except Exception as exc:
            status = "invalid_response" if isinstance(exc, ProviderProtocolError) else "unavailable"
            error_type = type(exc).__name__
            raise ProviderProtocolError("embedding matching unavailable or invalid") from exc
        finally:
            self.calls.append(ProviderCall(
                "embedding", self.provider_kind, response_model, self.is_real_model,
                (time.perf_counter() - start) * 1000, status,
                input_tokens=input_tokens, output_tokens=0, error_type=error_type,
            ))
