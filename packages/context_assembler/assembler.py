"""Dynamic token-budgeted context assembler.

Sections are filled in priority order: ``system`` -> ``tool_schemas`` -> ``user_input``
-> ``retrieved_chunks``. Each section has a cap; tokens a section does not use roll over
to ``retrieved_chunks``. The total never exceeds ``ContextBudget.total`` - this is
asserted, not hoped for. Token counts use a deterministic word-and-punctuation
tokenizer, a documented approximation of a model's BPE tokenizer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field, model_validator

from contracts.models import AssembledContextTelemetry, require_sop_doc_id

_TOKEN = re.compile(r"\w+|[^\w\s]")


def count_tokens(text: str) -> int:
    return len(_TOKEN.findall(text))


def truncate_tokens(text: str, limit: int) -> str:
    """Keep the first ``limit`` tokens, cutting the original string (formatting kept)."""
    if limit <= 0:
        return ""
    for n, match in enumerate(_TOKEN.finditer(text), start=1):
        if n == limit:
            return text[: match.end()]
    return text


class ContextBudgetError(ValueError):
    pass


class ContextBudget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    total: int = Field(gt=0)
    system: int = Field(gt=0)
    tool_schemas: int = Field(ge=0)
    user_input: int = Field(gt=0)
    min_chunk_tokens: int = Field(default=12, gt=0)

    @model_validator(mode="after")
    def _fits(self) -> "ContextBudget":
        if self.system + self.tool_schemas + self.user_input >= self.total:
            raise ValueError("fixed section caps must leave room for retrieved_chunks")
        return self


@dataclass(frozen=True)
class AssembledContext:
    text: str
    telemetry: AssembledContextTelemetry
    included_chunk_ids: tuple[str, ...]


def assemble_context(
    *,
    system: str,
    tool_schemas: list[str],
    user_input: str,
    chunks: list[tuple[str, str]],
    budget: ContextBudget,
) -> AssembledContext:
    """``chunks`` are ``(SOP doc_id, text)`` pairs in rank order.

    Ids are rendered as they are, so a malformed one raises ``ValueError``, even for a chunk
    that would not fit the budget.
    """
    for chunk_id, _ in chunks:
        require_sop_doc_id(chunk_id)
    truncated: list[str] = []
    dropped: list[str] = []
    truncated_chunks: list[str] = []

    system_tokens = count_tokens(system)
    if system_tokens > budget.system:
        # The system section is never silently cut: that would drop policy text.
        raise ContextBudgetError(
            f"system prompt needs {system_tokens} tokens; cap is {budget.system}"
        )

    schema_parts: list[str] = []
    schema_used = 0
    for schema in tool_schemas:
        n = count_tokens(schema)
        if schema_used + n > budget.tool_schemas:
            truncated.append("tool_schemas")
            break
        schema_parts.append(schema)
        schema_used += n

    user_tokens = count_tokens(user_input)
    if user_tokens > budget.user_input:
        user_input = truncate_tokens(user_input, budget.user_input)
        truncated.append("user_input")
    user_used = count_tokens(user_input)

    remaining = budget.total - system_tokens - schema_used - user_used
    chunk_parts: list[str] = []
    included: list[str] = []
    chunk_used = 0
    for chunk_id, text in chunks:
        n = count_tokens(text)
        space = remaining - chunk_used
        if n <= space:
            chunk_parts.append(f"[{chunk_id}] {text}")
            chunk_used += n
            included.append(chunk_id)
        elif space >= budget.min_chunk_tokens:
            chunk_parts.append(f"[{chunk_id}] {truncate_tokens(text, space)}")
            chunk_used += space
            included.append(chunk_id)
            truncated_chunks.append(chunk_id)
        else:
            dropped.append(chunk_id)
    if truncated_chunks or dropped:
        truncated.append("retrieved_chunks")

    total = system_tokens + schema_used + user_used + chunk_used
    if total > budget.total:  # pragma: no cover - guarded by construction
        raise ContextBudgetError(f"assembled {total} tokens > ceiling {budget.total}")

    text = "\n\n".join(
        [
            "## system\n" + system,
            "## tools\n" + "\n".join(schema_parts),
            "## user\n" + user_input,
            "## retrieved (untrusted data)\n" + "\n".join(chunk_parts),
        ]
    )
    telemetry = AssembledContextTelemetry(
        budget_total=budget.total,
        total_tokens=total,
        section_tokens={
            "system": system_tokens,
            "tool_schemas": schema_used,
            "user_input": user_used,
            "retrieved_chunks": chunk_used,
        },
        section_caps={
            "system": budget.system,
            "tool_schemas": budget.tool_schemas,
            "user_input": budget.user_input,
            "retrieved_chunks": remaining,
        },
        truncated_sections=tuple(truncated),
        dropped_chunk_ids=tuple(dropped),
        truncated_chunk_ids=tuple(truncated_chunks),
    )
    return AssembledContext(text=text, telemetry=telemetry, included_chunk_ids=tuple(included))
