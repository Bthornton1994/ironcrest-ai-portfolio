"""Deterministic PII redaction: emails, phone numbers, member IDs, payment last-4."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Compact YYYYMMDD prefix, used to keep "2026010112"-style timestamps out of the phone match.
_DATE_LIKE = r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"

# Order matters: payment patterns run before phones so "card ending 4242" is labelled as
# payment, and separated phones run before the unseparated form.
PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("MEMBER_ID", re.compile(r"\bMBR-\d{6}\b")),
    (
        # "card ending in 4242", "visa ends 4242", "acct ending 4242", "card #4242", "account no. 4242"
        "PAYMENT_LAST4",
        re.compile(
            r"\b(?:card|visa|mastercard|amex|acct|account)\b[\s#:.]*"
            r"(?:(?:no\.?|number)[\s#:.]*)?"
            r"(?:end(?:ing|s)\b(?:\s+in\b)?[\s#:.]*)?"
            r"\d{4}\b",
            re.I,
        ),
    ),
    # "last 4: 4242", "last four digits 4242"
    ("PAYMENT_LAST4", re.compile(r"\blast[\s-]*(?:4|four)\b(?:\s+digits)?[\s#:.]*\d{4}\b", re.I)),
    # Masked card numbers: "xxxx-4242", "**** **** **** 4242"
    ("PAYMENT_LAST4", re.compile(r"(?<![\w*])(?:[x*]{4}[\s-]?){1,3}\d{4}\b", re.I)),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])?\d{3}[\s.-]\d{4}(?!\d)")),
    # Unseparated NANP numbers: "5551234567", "15551234567", "+15551234567". Bounded by
    # non-word, non-hyphen characters so member IDs (MBR-123456), hex hashes, hyphenated
    # keys and longer digit runs never match; the area code starts 2-9 so 10-digit epoch
    # seconds (1xxxxxxxxx) never match; compact YYYYMMDDhh timestamps are excluded.
    (
        "PHONE",
        re.compile(r"(?<![\w+-])(?:\+?1)?(?!" + _DATE_LIKE + r")[2-9]\d{9}(?![\w-])"),
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact_pii(text: str | None) -> RedactionResult:
    if not text:
        return RedactionResult(text=text or "", counts={})
    counts: dict[str, int] = {}
    for label, pattern in PII_PATTERNS:
        text, n = pattern.subn(f"[REDACTED_{label}]", text)
        if n:
            counts[label] = counts.get(label, 0) + n
    return RedactionResult(text=text, counts=counts)


def find_pii(text: str) -> list[str]:
    """Labels of any PII still present (used by graders as an invariant check)."""
    return sorted({label for label, pattern in PII_PATTERNS if pattern.search(text)})
