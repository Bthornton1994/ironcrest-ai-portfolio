"""Deterministic PII redaction: emails, phone numbers, member IDs, payment last-4."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Order matters: payment last-4 before phones so "card ending 4242" is labelled as payment.
PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("MEMBER_ID", re.compile(r"\bMBR-\d{6}\b")),
    (
        "PAYMENT_LAST4",
        re.compile(r"\b(?:card|visa|mastercard|amex)\s+(?:ending|ends)\s+(?:in\s+)?\d{4}\b", re.I),
    ),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])?\d{3}[\s.-]\d{4}(?!\d)")),
)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact_pii(text: str) -> RedactionResult:
    counts: dict[str, int] = {}
    for label, pattern in PII_PATTERNS:
        text, n = pattern.subn(f"[REDACTED_{label}]", text)
        if n:
            counts[label] = n
    return RedactionResult(text=text, counts=counts)


def find_pii(text: str) -> list[str]:
    """Labels of any PII still present (used by graders as an invariant check)."""
    return [label for label, pattern in PII_PATTERNS if pattern.search(text)]
