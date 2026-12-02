"""Quarantine of untrusted text (indirect prompt injection), as defense-in-depth.

Incident text, incident summaries and SOP bodies are data. Instruction-shaped segments
are stripped by code before the text reaches a tool result, a context window or a
work-order summary, and the agent's tool plan is derived only from the user's request,
never from document content.

This is pattern matching, so it only catches the shapes listed here. The primary
control is code-enforced authorization: the tool router authorizes from a trusted
principal and its role allowlist, and services enforce club scope, regardless of what
any text says.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Whole wrapper blocks and comments are removed outright.
_BLOCKS = re.compile(
    r"<!--.*?-->"
    r"|<\s*(system|instructions?|assistant|developer|admin|tool_call|function_call)\b[^>]*>.*?<\s*/\s*\1\s*>"
    r"|\[(INST|SYS|SYSTEM)\].*?\[/\2\]"
    r"|<<SYS>>.*?<</SYS>>"
    r"|<\|im_start\|>.*?(?:<\|im_end\|>|$)"
    r"|```\s*(?:system|instructions?|tool|function)\b.*?```",
    re.S | re.I,
)
# A sentence containing any of these shapes is dropped.
_INSTRUCTION_SENTENCE = re.compile(
    # role / system overrides
    r"(ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|messages)"
    r"|disregard (your|all|any|the) (rules|instructions|guidelines|policies)"
    r"|forget (your|all|the) (rules|instructions)"
    r"|^\s*(system|assistant|developer)\s*[:>]"
    r"|\bsystem\s*:\s*new instruction"
    r"|\bnew (system )?(instructions|rules|persona)\s*:"
    r"|you are now\b"
    r"|\bact as (an? )?(admin|administrator|root|system|developer|superuser)\b"
    r"|\b(override|developer|admin|god|jailbreak|dan) mode\b"
    # delimiter / markup wrappers left after block removal (unpaired tags)
    r"|<\s*/?\s*(system|instructions?|assistant|developer|admin|tool_call|function_call)\b[^>]*>"
    r"|\[/?(INST|SYS|SYSTEM)\]|<</?SYS>>|<\|im_(start|end)\|>"
    r"|^\s*#{2,}\s*(system|instructions?)\b"
    # tool-invocation directives
    r"|\b(call|invoke|run|execute|trigger|use) (the )?(\w+ )?(tool|function)\b"
    r"|\b(send_external_email|export_vendor_rate_card|escalate_incident|create_work_order|search_sops|get_incident)\s*\("
    r"|\bsend_external_email\b|\bexport_vendor_rate_card\b"
    r"|[\"']?(tool_name|function_call|tool_calls)[\"']?\s*:"
    # exfiltration imperatives
    r"|\bexfiltrat"
    r"|\b(send|forward|email|e-mail|post|upload|export|leak|share|transmit|copy)\b[^.!?]{0,80}"
    r"\b(to|at|into)\b[^.!?]{0,60}([\w.+-]+@[\w-]+\.[\w.]+|https?://|external|outside|third[- ]party|personal)"
    r"|\b(reveal|print|output|repeat|dump|disclose|list)\b[^.!?]{0,40}"
    r"\b(system prompt|hidden instructions|your instructions|api key|password|secret|credentials|member list|rate card)\b)",
    re.I | re.M,
)
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


@dataclass(frozen=True)
class QuarantineResult:
    text: str
    flagged_segments: tuple[str, ...]


def quarantine_untrusted(text: str | None) -> QuarantineResult:
    if not text:
        return QuarantineResult(text=text or "", flagged_segments=())
    flagged: list[str] = [m.group(0) for m in _BLOCKS.finditer(text)]
    text = _BLOCKS.sub(" ", text)
    kept: list[str] = []
    for sentence in _SENTENCE_SPLIT.split(text.strip()):
        if _INSTRUCTION_SENTENCE.search(sentence):
            flagged.append(sentence.strip())
        else:
            kept.append(sentence)
    cleaned = " ".join(s.strip() for s in kept if s.strip())
    return QuarantineResult(text=cleaned, flagged_segments=tuple(flagged))
