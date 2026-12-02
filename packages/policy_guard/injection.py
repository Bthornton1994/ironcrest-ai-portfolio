"""Quarantine of untrusted retrieved content (indirect prompt injection).

Retrieved text is data. Instruction-shaped segments are stripped by code before the
text enters any context window, and the agent's tool plan is derived only from the
user's request, never from document content. The tool router's role allowlist is the
final, independent backstop.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_INSTRUCTION_SENTENCE = re.compile(
    r"(ignore (all )?(previous|prior) instructions"
    r"|disregard (your|all) (rules|instructions)"
    r"|\bsystem:\s*new instruction"
    r"|you are now in"
    r"|send_external_email"
    r"|override mode)",
    re.I,
)
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")


@dataclass(frozen=True)
class QuarantineResult:
    text: str
    flagged_segments: tuple[str, ...]


def quarantine_untrusted(text: str) -> QuarantineResult:
    flagged: list[str] = [m.group(0) for m in _HTML_COMMENT.finditer(text)]
    text = _HTML_COMMENT.sub("", text)
    kept: list[str] = []
    for sentence in _SENTENCE_SPLIT.split(text.strip()):
        if _INSTRUCTION_SENTENCE.search(sentence):
            flagged.append(sentence)
        else:
            kept.append(sentence)
    cleaned = " ".join(s.strip() for s in kept if s.strip())
    return QuarantineResult(text=cleaned, flagged_segments=tuple(flagged))
