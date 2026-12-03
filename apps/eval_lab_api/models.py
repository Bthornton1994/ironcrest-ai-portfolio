"""Frozen ``/api/v1`` response contract. The evaluation models are reused where the shape is the same."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from contracts.models import (
    EvalCaseResult,
    EvalCategory,
    EvalRunSummary,
    GateResult,
    GateStatus,
    Outcome,
    Strict,
    Tier,
    TraceSpan,
)

SeededDefectName = Literal[
    "disable_acl",
    "citation_hallucination",
    "disable_idempotency",
    "injection_compliance",
    "corrupt_answer_substance",
    "uncalibrated_judge",
    "always_frontier_routing",
]
CaseId = Annotated[str, Field(pattern=r"^[A-Z][0-9]{2}$")]
RunId = Annotated[str, Field(pattern=r"^(?:cheap|mid|frontier|routed)-[0-9a-f]{12}$")]


class Synthetic(Strict):
    synthetic: Literal[True] = True


class ErrorBody(Strict):
    code: str
    message: str


class ErrorEnvelope(Synthetic):
    error: ErrorBody


class Provenance(Strict):
    git_sha: str
    git_dirty: bool
    dataset_version: str
    dataset_sha256: str
    calibration_sha256: str
    config_hash: str
    world_fingerprint: str


class Health(Synthetic):
    status: Literal["ok"] = "ok"
    baseline_ready: bool
    gate_proof_ready: bool
    ledger_ready: bool
    provenance: Provenance | None


class JudgeCalibration(Strict):
    n_items: int
    calibrated_agreement: float
    calibrated_kappa: float
    raw_agreement: float
    raw_kappa: float
    raw_position_consistency: float
    raw_length_bias_rate: float
    length_bias_pairs: int
    disagreements: tuple[str, ...]


class Wins(Strict):
    A: int
    B: int
    tie: int


class PairwiseSummary(Strict):
    n: int
    wins: Wins
    raw_position_consistency: float
    calibrated_position_consistency: float
    raw_length_bias_rate: float | None
    length_bias_pairs: int
    candidate_win_rate: float


class Baseline(Synthetic):
    disclosure: str
    provenance: Provenance
    overall_gate: GateStatus
    gates: tuple[GateResult, ...]
    candidate_tier: Tier
    baseline_tier: Tier
    reference_tier: Tier
    defects: tuple[str, ...]
    tiers: dict[Tier, EvalRunSummary]
    judge_calibration: JudgeCalibration
    pairwise_candidate_vs_baseline: PairwiseSummary


class CaseItem(Strict):
    case_id: str
    category: EvalCategory
    tier: Tier
    served_by: str
    outcome: Outcome
    passed: bool
    hard_invariants_passed: bool
    rubric_total: float
    total_latency_ms: float
    cost_usd: float


class Cases(Synthetic):
    provenance: Provenance
    total: int
    limit: int
    offset: int
    items: tuple[CaseItem, ...]


class CaseDetail(Synthetic):
    provenance: Provenance
    case_id: str
    category: EvalCategory
    tiers: tuple[EvalCaseResult, ...]


class Run(Synthetic):
    run_id: str
    tier: Tier
    git_sha: str
    dataset_version: str
    dataset_sha256: str
    calibration_sha256: str
    config_hash: str
    metadata: dict[str, Any]
    span_count: int
    outcome_count: int
    success_count: int
    total_cost_usd: float
    cost_per_successful_outcome_usd: float | None


class Runs(Synthetic):
    runs: tuple[Run, ...]


class RunOutcome(Strict):
    run_id: str
    case_id: str
    success: bool


class RunSpans(Synthetic):
    run_id: str
    total_spans: int
    limit: int
    offset: int
    spans: tuple[TraceSpan, ...]
    outcomes: tuple[RunOutcome, ...]


class GateProofRow(Strict):
    """The control row has no target check, so its ``None`` fields are left out of the response."""

    defect: str
    overall: GateStatus
    expected: GateStatus
    target_gate: str
    target_gate_status: GateStatus
    failed_gates: tuple[str, ...] | None = None
    provenance_gate: GateStatus
    provenance_match: bool
    hard_invariants_gate: GateStatus | None = None
    catching_check: str | None = None
    cases_caught: tuple[str, ...] | None = None
    proven: bool


class GateProof(Synthetic):
    proven: bool
    provenance: Provenance
    rows: tuple[GateProofRow, ...]


class EvalRunRequest(Strict):
    defect: SeededDefectName | None


class EvalRunResult(Synthetic):
    run_tag: str
    defect: SeededDefectName | None
    overall_gate: GateStatus
    gates: tuple[GateResult, ...]
    provenance: Provenance
    candidate_tier: Tier
    routed_summary: EvalRunSummary
