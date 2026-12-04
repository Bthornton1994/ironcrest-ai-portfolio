"""FastAPI application for the frozen ``/api/v1`` contract.

The endpoints are plain functions, so FastAPI runs them on worker threads. Every store has one
connection behind a lock, opened for use from any thread.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Annotated, Any, get_args

from fastapi import APIRouter, Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, SecretStr
from starlette.exceptions import HTTPException

from contracts.models import ClubId, Principal
from control_center.engine import ControlCenter, ControlRequest, Outcome
from control_center.identity import ControlRefused, clean_text
from control_center_api.errors import ApiError, internal_error, refusal, storage_unavailable
from control_center_api.guards import (
    ALLOWED_ORIGINS,
    LOOPBACK_HOSTS,
    Cors,
    HostCheck,
    PreflightLimit,
    RequestGuard,
    canonical_host,
    envelope,
    log_failure,
)
from control_center_api.models import (
    ApprovalId,
    ApprovalItem,
    ApprovalResponse,
    Approvals,
    ApprovalStatus,
    Audit,
    AuditItem,
    BudgetItem,
    BudgetRequest,
    BudgetResponse,
    ControlProof,
    Counts,
    DecisionRequest,
    ExecutionId,
    ExecutionItem,
    ExecutionResponse,
    Executions,
    ExecutionStatus,
    Health,
    KillSwitchItem,
    KillSwitchRequest,
    KillSwitchResponse,
    OperatorItem,
    OutcomeModel,
    OutcomeResponse,
    OutcomeResult,
    Overview,
    SubmitRequest,
)
from control_center_api.proof import ProofFile

MAX_OFFSET = 2**63 - 1  # the largest integer SQLite can bind
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=MAX_OFFSET)]
Name = Annotated[str, Query(pattern=r"^[a-z_]{1,64}$")]

# The only names a validation message may repeat; anything else came from the caller.
_PARAMETERS = frozenset(
    "status club_id tool_name event outcome limit offset approval_id execution_id reason engaged cap_usd "
    "agent_id caller_role caller_club_id arguments idempotency_key".split()
)
_HTTP_ERRORS = {
    400: ("bad_request", "The request could not be read."),
    404: ("not_found", "There is nothing at this address."),
    405: ("method_not_allowed", "This address does not support that method."),
}


def _operator(request: Request) -> tuple[str, SecretStr]:
    ids = request.headers.getlist("x-operator-id")
    credentials = [SecretStr(value) for value in request.headers.getlist("x-operator-credential")]
    if len(ids) != 1 or len(credentials) != 1 or not ids[0].strip() or not credentials[0].get_secret_value().strip():
        raise refusal("operator_authentication_failed")
    return ids[0], credentials[0]


OperatorAuth = Annotated[tuple[str, SecretStr], Depends(_operator)]


# ---------------------------------------------------------------------------- rows to models


def _redacted(value: Any) -> Any:
    """Arguments are cleaned before they are stored. This also covers a row stored by other means."""
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, dict):
        return {key: _redacted(item) for key, item in value.items()}
    return [_redacted(item) for item in value] if isinstance(value, list) else value


def _shared(model: type[BaseModel], row: dict[str, Any]) -> dict[str, Any]:
    """The fields that have the same name in the row, and the caller, which does not."""
    caller = {"caller_role": row["on_behalf_of_role"], "caller_club_id": row["on_behalf_of_club"]}
    return caller | {name: row[name] for name in model.model_fields if name in row}


def _approval(row: dict[str, Any]) -> ApprovalItem:
    fields = _shared(ApprovalItem, row) | {"rule_ids": tuple(row["rule_ids"])}
    return ApprovalItem(**fields, arguments_redacted=_redacted(row["args"]))


def _execution(row: dict[str, Any]) -> ExecutionItem:
    return ExecutionItem(**_shared(ExecutionItem, row), last_reason=row["reason_code"])


def _kill_switch(row: dict[str, Any]) -> KillSwitchItem:
    return KillSwitchItem(**row | {"engaged": row["engaged"] != 0})


def _budget(row: dict[str, Any]) -> BudgetItem:
    cap, spent = row["cap_micro_usd"], row["spent_micro_usd"]
    return BudgetItem(
        **row,
        remaining_micro_usd=max(0, cap - spent),
        # Over 100 if the cap was lowered below the spend. A cap of 0 allows nothing, so it is used up.
        utilization_pct=round(100 * spent / cap, 2) if cap else 100.0,
    )


def _outcome(outcome: Outcome) -> OutcomeModel:
    result = outcome.result
    return OutcomeModel(
        status=outcome.status,
        reason_code=outcome.reason_code,
        tool_name=outcome.tool_name,
        policy_version=outcome.policy_version,
        rule_ids=outcome.rule_ids,
        approval_id=outcome.approval_id,
        execution_id=outcome.execution_id,
        result=None if result is None else OutcomeResult(ok=result.ok, data=result.output, error=result.error_code),
    )


# ---------------------------------------------------------------------------- endpoints


def _router(center: ControlCenter, proof: ProofFile) -> APIRouter:
    router = APIRouter(prefix="/api/v1")
    store = center.store

    def decided(approval_id: str) -> ApprovalResponse:
        _, rows = store.approvals_page(1, 0, approval_id=approval_id)
        return ApprovalResponse(approval=_approval(rows[0]))

    def settled(execution_id: str, outcome: Outcome) -> ExecutionResponse:
        _, rows = store.executions_page(1, 0, execution_id=execution_id)
        return ExecutionResponse(outcome=_outcome(outcome), execution=_execution(rows[0]))

    def answered(outcome: Outcome) -> OutcomeResponse:
        # Without an execution, a control refused the request, and that is an error. With one, the write
        # attempt was revoked while it ran, and the caller needs the execution id.
        if outcome.status == "refused" and outcome.execution_id is None:
            raise refusal(outcome.reason_code)
        return OutcomeResponse(outcome=_outcome(outcome))

    def asked(body: SubmitRequest) -> ControlRequest:
        caller = Principal(role=body.caller_role, club_id=body.caller_club_id)
        return ControlRequest(body.agent_id, caller, body.tool_name, body.arguments, body.idempotency_key)

    @router.get("/health")
    def health() -> Health:
        try:
            proof.load()
            available = True
        except ApiError:
            available = False
        return Health(
            policy_version=center.gateway.policy_version,
            policy_fingerprint=center.gateway.policy_fingerprint,
            proof_available=available,
        )

    @router.get("/overview")
    def overview() -> Overview:
        found = store.overview()
        counts = {f"approvals_{status}": found["approvals"].get(status, 0) for status in get_args(ApprovalStatus)}
        counts |= {f"executions_{status}": found["executions"].get(status, 0) for status in get_args(ExecutionStatus)}
        return Overview(
            policy_version=center.gateway.policy_version,
            policy_fingerprint=center.gateway.policy_fingerprint,
            agents=tuple(sorted(center.agents)),
            operators=tuple(OperatorItem(**row) for row in found["operators"]),
            kill_switches=tuple(_kill_switch(row) for row in found["kill_switches"]),
            budgets=tuple(_budget(row) for row in found["budgets"]),
            counts=Counts(**counts, backoffice_records=len(center.backoffice), audit_entries=found["audit_entries"]),
            breaker_state=center.breaker.state,
        )

    @router.get("/approvals")
    def approvals(
        status: ApprovalStatus | None = None,
        club_id: ClubId | None = None,
        tool_name: Name | None = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> Approvals:
        total, rows = store.approvals_page(limit, offset, status=status, target_club_id=club_id, tool_name=tool_name)
        return Approvals(total=total, limit=limit, offset=offset, items=tuple(_approval(row) for row in rows))

    @router.post("/approvals/{approval_id}/approve")
    def approve(approval_id: ApprovalId, body: DecisionRequest, operator: OperatorAuth) -> ApprovalResponse:
        center.approve(*operator, approval_id, body.reason)
        return decided(approval_id)

    @router.post("/approvals/{approval_id}/deny")
    def deny(approval_id: ApprovalId, body: DecisionRequest, operator: OperatorAuth) -> ApprovalResponse:
        center.deny(*operator, approval_id, body.reason)
        return decided(approval_id)

    @router.post("/approvals/{approval_id}/execute")
    def execute(approval_id: ApprovalId, body: SubmitRequest) -> OutcomeResponse:
        return answered(center.execute_approved(approval_id, asked(body)))

    @router.get("/executions")
    def executions(
        status: ExecutionStatus | None = None,
        club_id: ClubId | None = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> Executions:
        total, rows = store.executions_page(limit, offset, status=status, target_club_id=club_id)
        return Executions(total=total, limit=limit, offset=offset, items=tuple(_execution(row) for row in rows))

    @router.post("/executions/{execution_id}/replay")
    def replay(execution_id: ExecutionId, body: DecisionRequest, operator: OperatorAuth) -> ExecutionResponse:
        return settled(execution_id, center.replay_dead_letter(*operator, execution_id, body.reason))

    @router.post("/executions/{execution_id}/reconcile")
    def reconcile(execution_id: ExecutionId, body: DecisionRequest, operator: OperatorAuth) -> ExecutionResponse:
        return settled(execution_id, center.reconcile_pending_write(*operator, execution_id, body.reason))

    # The control center checks the scope itself, after it has authenticated the operator.
    @router.post("/kill-switches/{scope}")
    def kill_switch(scope: str, body: KillSwitchRequest, operator: OperatorAuth) -> KillSwitchResponse:
        center.set_kill_switch(*operator, scope, engaged=body.engaged, reason=body.reason)
        row = next(row for row in store.overview()["kill_switches"] if row["scope"] == scope)
        return KillSwitchResponse(kill_switch=_kill_switch(row))

    @router.post("/budgets/{scope}")
    def budget(scope: str, body: BudgetRequest, operator: OperatorAuth) -> BudgetResponse:
        center.set_budget_cap(*operator, scope, body.cap_usd, body.reason)
        row = next(row for row in store.overview()["budgets"] if row["scope"] == scope)
        return BudgetResponse(budget=_budget(row))

    @router.get("/audit")
    def audit(
        event: Name | None = None,
        outcome: Name | None = None,
        club_id: ClubId | None = None,
        tool_name: Name | None = None,
        limit: Limit = 50,
        offset: Offset = 0,
    ) -> Audit:
        wanted = {"event": event, "outcome": outcome, "club_id": club_id, "tool_name": tool_name}
        total, rows = store.audit_page(limit, offset, **wanted)
        return Audit(total=total, limit=limit, offset=offset, items=tuple(AuditItem(**row) for row in rows))

    @router.get("/control-proof")
    def control_proof() -> ControlProof:
        return proof.load()

    @router.post("/requests/submit")
    def submit(body: SubmitRequest) -> OutcomeResponse:
        return answered(center.submit(asked(body)))

    return router


def create_app(center: ControlCenter, proof_path: Path, host: str = "127.0.0.1") -> FastAPI:
    """The API over ``center``, which the caller closes. It answers to ``host`` and to loopback names only."""
    app = FastAPI(
        title="Ironcrest Agent Control Center",
        # The interactive docs load scripts from a CDN, and telemetry could be pointed at a remote
        # collector from the environment. The control center is offline, so both are off.
        openapi_url=None,
        telemetry={"auto_configure": False, "tracing": False, "metrics": False, "logs": False},
    )
    # The last one added runs first.
    app.add_middleware(RequestGuard)
    app.add_middleware(
        Cors,
        allow_origins=ALLOWED_ORIGINS,
        allow_methods=("GET", "POST"),
        allow_headers=("Content-Type", "X-Operator-Id", "X-Operator-Credential"),
        allow_credentials=False,
    )
    app.add_middleware(PreflightLimit)
    app.add_middleware(HostCheck, allowed=LOOPBACK_HOSTS | {canonical_host(host)})

    @app.exception_handler(ApiError)
    def api_error(_: Request, exc: ApiError) -> JSONResponse:
        return envelope(exc)

    @app.exception_handler(ControlRefused)
    def refused(_: Request, exc: ControlRefused) -> JSONResponse:
        return envelope(refusal(exc.code))

    @app.exception_handler(sqlite3.Error)
    def storage(_: Request, exc: sqlite3.Error) -> JSONResponse:
        log_failure(exc)
        return envelope(storage_unavailable())

    @app.exception_handler(RequestValidationError)
    def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        names = sorted({str(part) for error in exc.errors() for part in error["loc"]} & _PARAMETERS)
        detail = ", ".join(names) or "request body"
        return envelope(ApiError(422, "invalid_request", f"Missing or invalid: {detail}."))

    @app.exception_handler(HTTPException)
    def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        code, message = _HTTP_ERRORS.get(exc.status_code, ("http_error", "The request failed."))
        return envelope(ApiError(exc.status_code, code, message), dict(exc.headers or {}))

    @app.exception_handler(Exception)
    def unexpected(_: Request, __: Exception) -> JSONResponse:
        return envelope(internal_error())

    app.include_router(_router(center, ProofFile(proof_path, center.gateway)))
    return app
