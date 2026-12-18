"""Deterministic redaction applied BEFORE evidence reaches the LLM.

The language model is never the redaction boundary (DESIGN.md section 5).
Redaction is pure and testable; it never depends on model judgement. Two layers:

  1. value patterns - regexes matching secret-shaped substrings anywhere in a
     string value.
  2. field rules    - ECS field paths masked wholesale regardless of content.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

# (label, pattern). Order matters: most specific first.
_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----.*?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----",
            re.S,
        ),
    ),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b")),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
    ),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")),
]


def _mask(label: str) -> str:
    return f"[REDACTED:{label}]"


def redact_text(text: str) -> str:
    for label, pattern in _VALUE_PATTERNS:
        text = pattern.sub(_mask(label), text)
    return text


def redact_value(value: Any, *, path: str = "", drop_fields: frozenset[str] = frozenset()) -> Any:
    """Recursively redact a document.

    - any path in ``drop_fields`` is masked wholesale;
    - every string leaf is run through the value patterns;
    - lists and dicts are walked.
    """
    if path in drop_fields:
        return _mask("field")
    if isinstance(value, dict):
        return {
            key: redact_value(
                val, path=f"{path}.{key}" if path else key, drop_fields=drop_fields
            )
            for key, val in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item, path=path, drop_fields=drop_fields) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_doc(doc: dict[str, Any], drop_fields: Iterable[str] = ()) -> dict[str, Any]:
    return redact_value(doc, drop_fields=frozenset(drop_fields))
