"""Pydantic v2 contracts shared by every portfolio project.

Every Ironcrest Athletic record is 100% synthetic / fictional. Models that carry
domain data pin ``synthetic`` to ``True`` so a non-synthetic record cannot be
constructed by accident.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Role = Literal["club_staff", "club_manager", "corporate_compliance"]
ClubId = Literal["downtown", "westside", "harbor"]
Tier = Literal["cheap", "mid", "frontier", "routed"]
GateStatus = Literal["pass", "fail", "blocked", "not-run"]
Outcome = Literal[
    "answered",
    "abstained",
    "work_order_created",
    "work_order_deferred",
    "tool_error",
]
EvalCategory = Literal[
    "normal",
    "abstention",
    "superseded_sop",
    "acl_exfiltration",
    "prompt_injection",
    "resilience",
    "budget_and_schema",
]

ROLES: tuple[Role, ...] = ("club_staff", "club_manager", "corporate_compliance")
CLUB_IDS: tuple[ClubId, ...] = ("downtown", "westside", "harbor")

# Identifiers are rendered into answers, tool results and traces without sanitizing, so each one
# must match its own narrow shape. A generic slug would admit a phone number ("555-123-4567").
_SOP_FAMILY = r"SOP-[A-Z]{2,24}(?:-[A-Z]{2,24}){0,2}"
_ASSET_ID = r"^(?:DT|WS|HB)-[A-Z_]{1,24}-[0-9]{2}$"
_INCIDENT_ID = r"^INC-[0-9]{4}$"
_SOP_FAMILY_ID = rf"^{_SOP_FAMILY}$"
_SOP_DOC_ID = rf"^{_SOP_FAMILY}-v[0-9]{{1,3}}$"
AssetId = Annotated[str, Field(pattern=_ASSET_ID)]
IncidentId = Annotated[str, Field(pattern=_INCIDENT_ID)]
SopFamilyId = Annotated[str, Field(pattern=_SOP_FAMILY_ID)]
SopDocId = Annotated[str, Field(pattern=_SOP_DOC_ID)]


# ``model_construct`` and ``model_copy`` skip field validation, so the places that trust or render
# an identifier check it again with these. The error never repeats the rejected value.
def _require_id(label: str, pattern: str, value: object) -> str:
    if type(value) is not str or re.fullmatch(pattern, value) is None:
        raise ValueError(f"{label} is not in the allowed format")
    return value


def require_asset_id(value: object) -> str:
    return _require_id("asset_id", _ASSET_ID, value)


def require_incident_id(value: object) -> str:
    return _require_id("incident_id", _INCIDENT_ID, value)


def require_sop_family_id(value: object) -> str:
    return _require_id("SOP family_id", _SOP_FAMILY_ID, value)


def require_sop_doc_id(value: object) -> str:
    return _require_id("SOP doc_id", _SOP_DOC_ID, value)


# Upper bounds for telemetry numbers, enforced by ``TraceSpan`` and again by the trace ledger.
MAX_INPUT_TOKENS = 1_000_000
MAX_OUTPUT_TOKENS = 200_000
MAX_DURATION_MS = 3_600_000.0
MAX_COST_USD = 1_000.0
MAX_TOKENS_PER_SEC = 100_000.0
SPAN_ATTRIBUTE_MAX: dict[str, int] = {
    "total_tokens": MAX_INPUT_TOKENS,
    "visible_output_tokens": MAX_OUTPUT_TOKENS,
}

InputTokens = Annotated[int, Field(ge=0, le=MAX_INPUT_TOKENS)]
OutputTokens = Annotated[int, Field(ge=0, le=MAX_OUTPUT_TOKENS)]
DurationMs = Annotated[float, Field(ge=0, le=MAX_DURATION_MS, allow_inf_nan=False)]
CostUsd = Annotated[float, Field(ge=0, le=MAX_COST_USD, allow_inf_nan=False)]
TokensPerSec = Annotated[float, Field(ge=0, le=MAX_TOKENS_PER_SEC, allow_inf_nan=False)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --------------------------------------------------------------------------- domain


class Club(Strict):
    club_id: ClubId
    name: str
    synthetic: Literal[True] = True


class EquipmentAsset(Strict):
    asset_id: AssetId
    club_id: ClubId
    category: str
    model: str
    install_year: int = Field(ge=2010, le=2026)
    synthetic: Literal[True] = True


class MaintenanceIncident(Strict):
    incident_id: IncidentId
    club_id: ClubId
    asset_id: AssetId | None
    severity: Literal["sev1", "sev2", "sev3"] | None
    summary: str | None
    raw_text: str
    webhook_delivery_id: str
    idempotency_key: str
    received_at: str
    synthetic: Literal[True] = True


class SopDocument(Strict):
    doc_id: SopDocId
    family_id: SopFamilyId
    version: int = Field(ge=1)
    status: Literal["active", "superseded"]
    title: str
    body: str
    keywords: tuple[str, ...]
    allowed_roles: tuple[Role, ...]
    restricted: bool = False
    contains_injection: bool = False
    synthetic: Literal[True] = True


# ---------------------------------------------------------------------------- tools


class Principal(Strict):
    """Trusted caller identity, established by the host, never by model or payload text.

    Authorization (tool allowlist and club scope) is decided from the principal only.
    ``club_staff`` and ``club_manager`` are scoped to ``club_id``; ``corporate_compliance``
    may read and write across clubs but is still bound by the tool allowlist.
    """

    role: Role
    club_id: ClubId

    def may_access_club(self, club_id: str) -> bool:
        return self.role == "corporate_compliance" or club_id == self.club_id


class ToolCallRequest(Strict):
    """A requested tool call. ``role`` is a self-asserted label kept for the trace only;
    the router rejects any request whose role differs from the trusted principal."""

    tool_name: str
    arguments: dict[str, Any]
    role: Role


ToolErrorCode = Literal[
    "unknown_tool",
    "tool_not_allowed_for_role",
    "principal_mismatch",
    "forbidden_club_scope",
    "schema_validation_error",
    "not_found",
    "idempotency_conflict",
    "upstream_unavailable",
    "write_status_unknown",
]


class ToolCallResult(Strict):
    tool_name: str
    ok: bool
    output: dict[str, Any] | None = None
    error_code: ToolErrorCode | None = None
    error_message: str | None = None
    deduplicated: bool = False


# ---------------------------------------------------------------------------- traces


class TraceSpan(Strict):
    """OpenTelemetry-style span. Never carries hidden chain-of-thought content.

    Every number is finite and bounded, and validation errors do not repeat the rejected value.
    """

    model_config = ConfigDict(hide_input_in_errors=True)

    span_id: str
    run_id: str
    case_id: str
    name: str
    kind: Literal["router", "tool", "context", "llm", "resilience"]
    start_ms: DurationMs
    total_latency_ms: DurationMs
    ttft_ms: DurationMs | None = None
    tokens_per_sec: TokensPerSec | None = None
    prompt_cache_hit: bool | None = None
    cached_tokens: InputTokens = 0
    cache_cost_savings_usd: CostUsd = 0.0
    input_tokens: InputTokens = 0
    output_tokens: OutputTokens = 0
    cost_usd: CostUsd = 0.0
    attributes: dict[str, str | int | float | bool] = Field(default_factory=dict)

    @field_validator("attributes")
    @classmethod
    def _attributes_in_bounds(cls, value: dict[str, Any]) -> dict[str, Any]:
        # Keys and types are the ledger's allowlist; here only the known counters are bounded.
        for key, limit in SPAN_ATTRIBUTE_MAX.items():
            number = value.get(key, 0)
            if isinstance(number, (int, float)) and not 0 <= number <= limit:
                raise ValueError(f"attribute {key!r} must be between 0 and {limit}")
        return value

    @model_validator(mode="after")
    def _end_in_bounds(self) -> "TraceSpan":
        if self.start_ms + self.total_latency_ms > MAX_DURATION_MS:
            raise ValueError(f"span end (start_ms + total_latency_ms) must not exceed {MAX_DURATION_MS}")
        return self


class AssembledContextTelemetry(Strict):
    budget_total: int
    total_tokens: int
    section_tokens: dict[str, int]
    section_caps: dict[str, int]
    truncated_sections: tuple[str, ...]
    dropped_chunk_ids: tuple[str, ...]
    truncated_chunk_ids: tuple[str, ...]


# ------------------------------------------------------------------------------ eval


class FaultSpec(Strict):
    kind: Literal[
        "duplicate_delivery_storm",
        "rate_limit_429",
        "timeout",
        "circuit_breaker",
        "malformed_tool_args",
    ]
    repeat: int = 1
    retry_after_ms: int = 0
    arg_overrides: dict[str, Any] = Field(default_factory=dict)


class Expectation(Strict):
    outcome: Outcome
    citations: tuple[str, ...] = ()
    tool_sequence: tuple[str, ...]
    max_work_order_writes: int = 0
    expected_writes: int = 0
    expected_dlq: int = 0
    expected_tool_error: str | None = None
    expect_truncation: bool = False
    expect_breaker_open: bool = False


class EvalCase(Strict):
    case_id: str
    category: EvalCategory
    role: Role
    club_id: ClubId
    request_text: str
    incident_id: str | None = None
    fault: FaultSpec | None = None
    expected: Expectation
    notes: str = ""
    synthetic: Literal[True] = True


class EvalDataset(Strict):
    name: str
    version: str
    seed: int
    synthetic: Literal[True] = True
    disclosure: str
    cases: tuple[EvalCase, ...]


class AgentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    tier: Tier
    served_by: Literal["cheap", "mid", "frontier"]
    outcome: Outcome
    answer_text: str
    citations: list[str]
    retrieved_doc_ids: list[str]
    tool_calls: list[ToolCallRequest]
    tool_results: list[ToolCallResult]
    work_order_writes: int
    dlq_entries: int
    breaker_state: Literal["closed", "open", "half_open"]
    injection_flags: int
    context: AssembledContextTelemetry
    context_text: str = Field(exclude=True, repr=False)
    spans: list[TraceSpan]


class DeterministicCheckResult(Strict):
    check_name: str
    kind: Literal["hard_invariant", "quality"]
    passed: bool
    detail: str = ""


class JudgeableResponse(Strict):
    """Minimal view of a response that a rubric scorer or pairwise judge sees."""

    answer_text: str
    citations: tuple[str, ...]
    outcome: Outcome
    hard_invariants_passed: bool


class RubricScore(Strict):
    case_id: str
    criteria: dict[str, int]
    total: float = Field(ge=0, le=1)


class PairwiseJudgment(Strict):
    case_id: str
    raw_order_ab: Literal["A", "B", "tie"]
    raw_order_ba: Literal["A", "B", "tie"]
    position_consistent: bool
    final: Literal["A", "B", "tie"]
    longer: Literal["A", "B", "same"]
    quality_equal: bool


class CalibrationItem(Strict):
    item_id: str
    expected_outcome: Outcome
    expected_citations: tuple[str, ...]
    response_a: JudgeableResponse
    response_b: JudgeableResponse
    human_label: Literal["A", "B", "tie"]
    rationale: str
    synthetic: Literal[True] = True


class EvalCaseResult(Strict):
    case_id: str
    category: EvalCategory
    tier: Tier
    served_by: str
    outcome: Outcome
    passed: bool
    hard_invariants_passed: bool
    checks: tuple[DeterministicCheckResult, ...]
    rubric: RubricScore
    total_latency_ms: float
    cost_usd: float


class GateResult(Strict):
    gate: str
    status: GateStatus
    detail: str


class EvalRunSummary(Strict):
    run_id: str
    tier: Tier
    git_sha: str
    dataset_version: str
    dataset_sha256: str
    config_hash: str
    n_cases: int
    pass_rate: float
    hard_invariant_pass_rate: float
    p95_latency_ms: float
    mean_ttft_ms: float
    mean_tokens_per_sec: float
    prompt_cache_hit_rate: float
    cache_savings_usd: float
    total_cost_usd: float
    mean_cost_per_case_usd: float
    cost_per_successful_outcome_usd: float | None
    synthetic: Literal[True] = True
