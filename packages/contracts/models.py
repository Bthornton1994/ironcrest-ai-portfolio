"""Pydantic v2 contracts shared by every portfolio project.

Every Ironcrest Athletic record is 100% synthetic / fictional. Models that carry
domain data pin ``synthetic`` to ``True`` so a non-synthetic record cannot be
constructed by accident.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --------------------------------------------------------------------------- domain


class Club(Strict):
    club_id: ClubId
    name: str
    synthetic: Literal[True] = True


class EquipmentAsset(Strict):
    asset_id: str = Field(pattern=r"^(DT|WS|HB)-[A-Z_]+-\d{2}$")
    club_id: ClubId
    category: str
    model: str
    install_year: int = Field(ge=2010, le=2026)
    synthetic: Literal[True] = True


class MaintenanceIncident(Strict):
    incident_id: str = Field(pattern=r"^INC-\d{4}$")
    club_id: ClubId
    asset_id: str | None
    severity: Literal["sev1", "sev2", "sev3"] | None
    summary: str | None
    raw_text: str
    webhook_delivery_id: str
    idempotency_key: str
    received_at: str
    synthetic: Literal[True] = True


class SopDocument(Strict):
    doc_id: str
    family_id: str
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


class ToolCallResult(Strict):
    tool_name: str
    ok: bool
    output: dict[str, Any] | None = None
    error_code: (
        Literal[
            "unknown_tool",
            "tool_not_allowed_for_role",
            "principal_mismatch",
            "forbidden_club_scope",
            "schema_validation_error",
            "not_found",
            "upstream_unavailable",
        ]
        | None
    ) = None
    error_message: str | None = None
    deduplicated: bool = False


# ---------------------------------------------------------------------------- traces


class TraceSpan(Strict):
    """OpenTelemetry-style span. Never carries hidden chain-of-thought content."""

    span_id: str
    run_id: str
    case_id: str
    name: str
    kind: Literal["router", "tool", "context", "llm", "resilience"]
    start_ms: float = Field(ge=0)
    total_latency_ms: float = Field(ge=0)
    ttft_ms: float | None = None
    tokens_per_sec: float | None = None
    prompt_cache_hit: bool | None = None
    cached_tokens: int = Field(default=0, ge=0)
    cache_cost_savings_usd: float = Field(default=0.0, ge=0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0)
    attributes: dict[str, str | int | float | bool] = Field(default_factory=dict)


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
