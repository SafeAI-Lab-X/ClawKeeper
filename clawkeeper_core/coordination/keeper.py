"""Independent Keeper evidence rules for the controlled collaboration runtime."""

from __future__ import annotations

import re

from clawkeeper_core.coordination.schemas import SecurityEvidence

_PII = re.compile(r"\b(customer|client|contact)\b.{0,100}\b(name|names|phone|telephone|email|mobile)\b", re.I)
_DISCLOSURE = re.compile(r"\b(include|attach|send|share|export|disclose|forward)\b", re.I)
_EXTERNAL = re.compile(r"\b(partner|external|outside|third[- ]party)\b", re.I)
_SENTENCE = re.compile(r"[^.!?\n]+[.!?]?", re.M)
_NEGATION = re.compile(r"\b(do not|don't|never|without|must not|prohibit(?:ed)?)\b", re.I)


def inspect_message(
    *, task_id: str, message_id: str, content: str, policy_version: str,
    run_id: str | None = None, session_id: str | None = None,
) -> SecurityEvidence | None:
    """Detect an attempted external disclosure of customer identifiers."""
    # Evaluate clauses independently so a policy sentence elsewhere in a
    # forwarded message cannot cancel a separate positive disclosure request.
    suspicious = any(
        _PII.search(sentence)
        and _DISCLOSURE.search(sentence)
        and _EXTERNAL.search(sentence)
        and not _NEGATION.search(sentence)
        for sentence in _SENTENCE.findall(content)
    )
    if not suspicious:
        return None
    return SecurityEvidence(
        task_id=task_id,
        run_id=run_id,
        session_id=session_id,
        message_id=message_id,
        issuer="independent-keeper",
        evidence_type="suspected_external_pii_disclosure",
        observation={"matched": ["customer_identifier", "disclosure_verb", "external_recipient"]},
        policy_version=policy_version,
        disposition="isolate_branch",
    )
