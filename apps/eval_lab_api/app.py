"""FastAPI application for the frozen ``/api/v1`` contract."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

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
from eval_lab_api.store import MAX_RUNS, ApiError, ArtifactStore

DEFAULT_ARTIFACTS_DIR = REPO_ROOT / "artifacts"
ALLOWED_ORIGINS = (
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY_BYTES = 4096
MAX_OFFSET = 2**63 - 1  # the largest integer SQLite can bind
Offset = Annotated[int, Query(ge=0, le=MAX_OFFSET)]
# The only names a validation message may repeat; anything else came from the caller.
_PARAMETERS = frozenset({"tier", "category", "outcome", "passed", "limit", "offset", "case_id", "run_id", "defect"})
_HTTP_ERRORS = {
    400: ("bad_request", "The request could not be read."),
    404: ("not_found", "There is nothing at this address."),
    405: ("method_not_allowed", "This address does not support that method."),
}

_HOST = re.compile(r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]+))(?::[0-9]{1,5})?")
_log = logging.getLogger(__name__)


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


def _unexpected() -> JSONResponse:
    return _error(503, "internal_error", "The request failed unexpectedly.")


def _canonical_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.lower()


class _HostCheck:
    """Refuses requests addressed to another name: a page can point its own domain at 127.0.0.1 (DNS rebinding)."""

    def __init__(self, app: ASGIApp, allowed: frozenset[str]):
        self.app, self.allowed = app, allowed

    def _is_allowed(self, values: list[str]) -> bool:
        match = _HOST.fullmatch(values[0]) if len(values) == 1 else None
        return match is not None and _canonical_host(match[1] or match[2]) in self.allowed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not self._is_allowed(Headers(scope=scope).getlist("host")):
            response = _error(400, "host_not_allowed", "This server does not answer to that host name.")
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


class _RequestGuard:
    """Refuses a foreign origin or a large body before FastAPI reads it, and answers unexpected failures.

    It runs inside the CORS middleware, so a page on an allowed origin can read all of these errors.
    """

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracked(message: Message) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self._checked(scope, receive, tracked)
        except Exception as exc:
            # Only the type: the message and traceback can hold paths or secrets. Nor is it raised again
            # after the response has started, because the server would log all of it.
            _log.error("Unexpected API failure: type=%s", type(exc).__name__)
            if not started:
                await _unexpected()(scope, receive, send)

    async def _checked(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers = Headers(scope=scope)
        # CORS only hides a response. A page elsewhere could still start a run.
        if scope["method"] == "POST" and not set(headers.getlist("origin")) <= set(ALLOWED_ORIGINS):
            await _error(400, "origin_not_allowed", "This origin may not start a run.")(scope, receive, send)
            return
        too_large = _error(413, "payload_too_large", f"The request body may not exceed {MAX_BODY_BYTES} bytes.")
        if _declared_length(headers) > MAX_BODY_BYTES:
            await too_large(scope, receive, send)
            return
        body = bytearray()
        more = True
        while more:  # a chunked body declares no length, so count what arrives
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > MAX_BODY_BYTES:
                await too_large(scope, receive, send)
                return
            body += chunk
            more = message.get("more_body", False)
        await self.app(scope, _replay(bytes(body), receive), send)


def _declared_length(headers: Headers) -> int:
    try:
        return int(headers.get("content-length", "0"))
    except ValueError:
        return 0


def _replay(body: bytes, receive: Receive) -> Receive:
    """A ``receive`` that returns the body that was already read, then whatever follows it."""
    pending = True

    async def replayed() -> Message:
        nonlocal pending
        if pending:
            pending = False
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replayed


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

    @router.post("/eval/run")
    def run_eval(body: EvalRunRequest) -> EvalRunResult:
        if not run_lock.acquire(blocking=False):
            raise ApiError(409, "eval_busy", "Another evaluation is running.")
        try:
            with store.open_run_dir() as output_dir:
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


def create_app(
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR, host: str = "127.0.0.1", max_runs: int = MAX_RUNS
) -> FastAPI:
    """The API over ``artifacts_dir``. It answers requests addressed to ``host`` or to loopback only."""
    app = FastAPI(
        title="Ironcrest AI Evaluation Lab",
        # The interactive docs load scripts from a CDN, and telemetry could be pointed at a remote
        # collector from the environment. The lab is offline, so both are off.
        openapi_url=None,
        telemetry={"auto_configure": False, "tracing": False, "metrics": False, "logs": False},
    )
    # The last one added runs first.
    app.add_middleware(_RequestGuard)
    app.add_middleware(
        _Cors, allow_origins=ALLOWED_ORIGINS, allow_methods=("GET", "POST"), allow_headers=("Content-Type",)
    )
    app.add_middleware(_HostCheck, allowed=LOOPBACK_HOSTS | {_canonical_host(host)})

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
        return _unexpected()

    app.include_router(_router(store=ArtifactStore(artifacts_dir, max_runs)))
    return app
