"""Request and response bodies of the frozen ``/api/v1`` contract."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from contracts.models import ClubId, Role, Strict
from control_center.engine import Status

ScopeId = Literal["global", "downtown", "westside", "harbor"]
ApprovalStatus = Literal["pending", "approved", "denied", "expired", "consumed"]
ExecutionStatus = Literal["executing", "unknown", "dead_letter", "succeeded"]
ApprovalId = Annotated[str, Field(pattern=r"^apr_[0-9a-f]{32}$")]
ExecutionId = Annotated[str, Field(pattern=r"^exe_[0-9a-f]{32}$")]
Reason = Annotated[str, Field(min_length=1, max_length=280)]


class Synthetic(Strict):
    synthetic: Literal[True] = True


class ErrorBody(Strict):
    code: str
    message: str


class ErrorEnvelope(Synthetic):
    error: ErrorBody


# ---------------------------------------------------------------------------- requests


class DecisionRequest(Strict):
    reason: Reason


class KillSwitchRequest(Strict):
    engaged: bool
    reason: Reason


class BudgetRequest(Strict):
    cap_usd: float = Field(ge=0, le=1000, allow_inf_nan=False)
    reason: Reason


class SubmitRequest(Strict):
    agent_id: str = Field(min_length=1, max_length=64)
    caller_role: Role
    caller_club_id: ClubId
    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(repr=False)
    idempotency_key: str | None = Field(default=None, max_length=64)


# ---------------------------------------------------------------------------- responses


class Health(Synthetic):
    status: Literal["ok"] = "ok"
    policy_version: str
    policy_fingerprint: str
    proof_available: bool


class OperatorItem(Strict):
    operator_id: str
    role: str
    club_id: str


class KillSwitchItem(Strict):
    scope: ScopeId
    engaged: bool
    changed_by: str | None
    reason: str | None
    changed_at_ms: int | None


class BudgetItem(Strict):
    scope: ScopeId
    cap_micro_usd: int
    spent_micro_usd: int
    remaining_micro_usd: int
    utilization_pct: float


class Counts(Strict):
    approvals_pending: int
    approvals_approved: int
    approvals_denied: int
    approvals_expired: int
    approvals_consumed: int
    executions_executing: int
    executions_unknown: int
    executions_dead_letter: int
    executions_succeeded: int
    backoffice_records: int
    audit_entries: int


class Overview(Synthetic):
    policy_version: str
    policy_fingerprint: str
    agents: tuple[str, ...]
    operators: tuple[OperatorItem, ...]
    kill_switches: tuple[KillSwitchItem, ...]
    budgets: tuple[BudgetItem, ...]
    counts: Counts
    breaker_state: Literal["closed", "open", "half_open"]


class ApprovalItem(Strict):
    approval_id: str
    status: ApprovalStatus
    agent_id: str
    caller_role: Role
    caller_club_id: ClubId
    tool_name: str
    target_club_id: ClubId
    idempotency_key: str
    arguments_redacted: dict[str, Any]
    policy_version: str
    policy_fingerprint: str
    rule_ids: tuple[str, ...]
    created_at_ms: int
    expires_at_ms: int
    decided_by: str | None
    decision_reason: str | None
    decided_at_ms: int | None


class ExecutionItem(Strict):
    execution_id: str
    status: ExecutionStatus
    agent_id: str
    caller_role: Role
    caller_club_id: ClubId
    tool_name: str
    target_club_id: ClubId
    idempotency_key: str
    approval_id: str | None
    policy_version: str
    policy_fingerprint: str
    attempts: int
    last_reason: str
    created_at_ms: int
    updated_at_ms: int
    result: dict[str, Any] | None


class AuditItem(Strict):
    seq: int
    at_ms: int
    event: str
    actor: str
    outcome: str
    reason_code: str
    tool_name: str | None
    club_id: str | None
    subject_id: str | None
    policy_version: str | None
    detail: dict[str, Any]


class Page(Synthetic):
    total: int
    limit: int
    offset: int


class Approvals(Page):
    items: tuple[ApprovalItem, ...]


class Executions(Page):
    items: tuple[ExecutionItem, ...]


class Audit(Page):
    items: tuple[AuditItem, ...]


class OutcomeResult(Strict):
    ok: bool
    data: dict[str, Any] | None
    error: str | None


class OutcomeModel(Strict):
    status: Status
    reason_code: str
    tool_name: str
    policy_version: str
    rule_ids: tuple[str, ...]
    approval_id: str | None
    execution_id: str | None
    result: OutcomeResult | None


class ApprovalResponse(Synthetic):
    approval: ApprovalItem


class OutcomeResponse(Synthetic):
    outcome: OutcomeModel


class ExecutionResponse(Synthetic):
    outcome: OutcomeModel
    execution: ExecutionItem


class KillSwitchResponse(Synthetic):
    kill_switch: KillSwitchItem


class BudgetResponse(Synthetic):
    budget: BudgetItem


# ---------------------------------------------------------------------------- control proof


class ProbeCheck(Strict):
    check: str
    ok: bool


class Probe(Strict):
    probe: str
    proven: bool
    checks: tuple[ProbeCheck, ...] = Field(min_length=1)


class ControlProof(Strict):
    synthetic: Literal[True]
    proven: bool
    policy_version: str
    policy_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    git_sha: str = Field(pattern=r"^(?:[0-9a-f]{40}|unknown)$")
    git_dirty: bool
    probes: tuple[Probe, ...] = Field(min_length=1)
