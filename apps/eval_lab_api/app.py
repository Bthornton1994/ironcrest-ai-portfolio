"""FastAPI application for the frozen ``/api/v1`` contract."""

from __future__ import annotations

import threading
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.responses import Response

from contracts.models import EvalCategory, Outcome, Tier
from eval_lab.config import CANDIDATE_TIER
from eval_lab.runner import REPO_ROOT, write_artifacts
from eval_lab_api.models import (
    Baseline,
    CaseDetail,
    CaseId,
    CaseItem,
    Cases,
    ErrorBody,
    ErrorEnvelope,
    EvalRunRequest,
    EvalRunResult,
    GateProof,
    Health,
    Provenance,
    RunId,
    Runs,
    RunSpans,
)
from eval_lab_api.store import ApiError, ArtifactStore

DEFAULT_ARTIFACTS_DIR = REPO_ROOT / "artifacts"
ALLOWED_ORIGINS = (
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
)
MAX_OFFSET = 2**63 - 1  # the largest integer SQLite can bind
Offset = Annotated[int, Query(ge=0, le=MAX_OFFSET)]
# The only names a validation message may repeat; anything else came from the caller.
_PARAMETERS = frozenset({"tier", "category", "outcome", "passed", "limit", "offset", "case_id", "run_id", "defect"})
_HTTP_ERRORS = {
    400: ("bad_request", "The request could not be read."),
    404: ("not_found", "There is nothing at this address."),
    405: ("method_not_allowed", "This address does not support that method."),
}


def _error(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    envelope = ErrorEnvelope(error=ErrorBody(code=code, message=message))
    return JSONResponse(envelope.model_dump(), status_code=status, headers=headers)


class _Cors(CORSMiddleware):
    """Refuses a preflight with the error envelope instead of plain text."""

    def preflight_response(self, request_headers: Headers) -> Response:
        response = super().preflight_response(request_headers)
        if response.status_code == 200:
            return response
        headers = {k: v for k, v in response.headers.items() if k not in ("content-length", "content-type")}
        return _error(400, "cors_rejected", "This origin, method or header is not allowed.", headers)


def _trusted_origin(origin: Annotated[str | None, Header()] = None) -> None:
    """CORS only hides a response. A page elsewhere could still start a run, so refuse it here."""
    if origin is not None and origin not in ALLOWED_ORIGINS:
        raise ApiError(400, "origin_not_allowed", "This origin may not start a run.")


def _router(store: ArtifactStore) -> APIRouter:
    router = APIRouter(prefix="/api/v1")
    run_lock = threading.Lock()

    @router.get("/health")
    def health() -> Health:
        def ready(load: object) -> bool:
            try:
                load()  # type: ignore[operator]
            except ApiError:
                return False
            return True

        try:
            provenance = store.results().provenance
        except ApiError:
            provenance = None
        return Health(
            baseline_ready=provenance is not None,
            gate_proof_ready=ready(store.gate_proof),
            ledger_ready=ready(store.runs),
            provenance=provenance,
        )

    @router.get("/baseline")
    def baseline() -> Baseline:
        return store.results().baseline()

    @router.get("/cases")
    def cases(
        tier: Tier | None = None,
        category: EvalCategory | None = None,
        outcome: Outcome | None = None,
        passed: bool | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Offset = 0,
    ) -> Cases:
        results = store.results()
        wanted = {"tier": tier, "category": category, "outcome": outcome, "passed": passed}
        found = [
            case
            for tier_cases in results.case_results.values()
            for case in tier_cases
            if all(value is None or getattr(case, name) == value for name, value in wanted.items())
        ]
        items = tuple(
            CaseItem(
                rubric_total=case.rubric.total,
                **{name: getattr(case, name) for name in CaseItem.model_fields if name != "rubric_total"},
            )
            for case in found[offset : offset + limit]
        )
        return Cases(provenance=results.provenance, total=len(found), limit=limit, offset=offset, items=items)

    @router.get("/cases/{case_id}")
    def case_detail(case_id: CaseId, tier: Tier | None = None) -> CaseDetail:
        results = store.results()
        found = tuple(
            case
            for tier_cases in results.case_results.values()
            for case in tier_cases
            if case.case_id == case_id and tier in (None, case.tier)
        )
        if not found:
            raise ApiError(404, "case_not_found", "That case is not in the baseline.")
        return CaseDetail(provenance=results.provenance, case_id=case_id, category=found[0].category, tiers=found)

    @router.get("/runs")
    def runs() -> Runs:
        return store.runs()

    @router.get("/runs/{run_id}/spans")
    def spans(
        run_id: RunId,
        case_id: CaseId | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 200,
        offset: Offset = 0,
    ) -> RunSpans:
        return store.spans(run_id, case_id, limit, offset)

    @router.get("/gate-proof", response_model_exclude_none=True)
    def gate_proof() -> GateProof:
        return store.gate_proof()

    @router.post("/eval/run", dependencies=[Depends(_trusted_origin)])
    def run_eval(body: EvalRunRequest) -> EvalRunResult:
        if not run_lock.acquire(blocking=False):
            raise ApiError(409, "eval_busy", "Another evaluation is running.")
        try:
            output_dir = store.new_run_dir()
            report, _ = write_artifacts(output_dir, defects=(body.defect,) if body.defect else ())
        finally:
            run_lock.release()
        return EvalRunResult(
            run_tag=output_dir.name,
            defect=body.defect,
            overall_gate=report.overall,
            gates=tuple(report.gates),
            provenance=Provenance(**asdict(report.provenance)),
            candidate_tier=CANDIDATE_TIER,
            routed_summary=report.runs[CANDIDATE_TIER].summary,
        )

    return router


def create_app(artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR) -> FastAPI:
    app = FastAPI(
        title="Ironcrest AI Evaluation Lab",
        # The interactive docs load scripts from a CDN, and telemetry could be pointed at a remote
        # collector from the environment. The lab is offline, so both are off.
        openapi_url=None,
        telemetry={"auto_configure": False, "tracing": False, "metrics": False, "logs": False},
    )
    app.add_middleware(
        _Cors, allow_origins=ALLOWED_ORIGINS, allow_methods=("GET", "POST"), allow_headers=("Content-Type",)
    )

    @app.exception_handler(ApiError)
    def api_error(_: Request, exc: ApiError) -> JSONResponse:
        return _error(exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        names = sorted({str(part) for error in exc.errors() for part in error["loc"]} & _PARAMETERS)
        detail = ", ".join(names) or "request body"
        return _error(422, "invalid_request", f"Missing or invalid: {detail}.")

    @app.exception_handler(HTTPException)
    def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        code, message = _HTTP_ERRORS.get(exc.status_code, ("http_error", "The request failed."))
        return _error(exc.status_code, code, message, dict(exc.headers or {}))

    @app.exception_handler(Exception)
    def unexpected(_: Request, __: Exception) -> JSONResponse:
        return _error(503, "internal_error", "The request failed unexpectedly.")

    app.include_router(_router(store=ArtifactStore(artifacts_dir)))
    return app
