"""Middleware that refuses a request before FastAPI reads it. Adapted from ``eval_lab_api``."""

from __future__ import annotations

import ipaddress
import logging
import re

from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from control_center_api.errors import ApiError, internal_error
from control_center_api.models import ErrorBody, ErrorEnvelope

ALLOWED_ORIGINS = (
    "http://127.0.0.1:5174",
    "http://localhost:5174",
    "http://127.0.0.1:4174",
    "http://localhost:4174",
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY_BYTES = 4096

_HOST = re.compile(r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]+))(?::[0-9]{1,5})?")
_log = logging.getLogger(__name__)


def envelope(error: ApiError, headers: dict[str, str] | None = None) -> JSONResponse:
    body = ErrorEnvelope(error=ErrorBody(code=error.code, message=error.message))
    return JSONResponse(body.model_dump(), status_code=error.status, headers=headers)


def log_failure(exc: Exception) -> None:
    """Only the type: the message and traceback can hold paths, data or secrets."""
    _log.error("Unexpected API failure: type=%s", type(exc).__name__)


class Cors(CORSMiddleware):
    """Refuses a preflight with the error envelope instead of plain text."""

    def preflight_response(self, request_headers: Headers) -> Response:
        response = super().preflight_response(request_headers)
        if response.status_code == 200:
            return response
        headers = {k: v for k, v in response.headers.items() if k not in ("content-length", "content-type")}
        return envelope(ApiError(400, "cors_rejected", "This origin, method or header is not allowed."), headers)


def canonical_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.lower()


class HostCheck:
    """Refuses requests addressed to another name: a page can point its own domain at 127.0.0.1 (DNS rebinding)."""

    def __init__(self, app: ASGIApp, allowed: frozenset[str]):
        self.app, self.allowed = app, allowed

    def _is_allowed(self, values: list[str]) -> bool:
        match = _HOST.fullmatch(values[0]) if len(values) == 1 else None
        return match is not None and canonical_host(match[1] or match[2]) in self.allowed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not self._is_allowed(Headers(scope=scope).getlist("host")):
            refused = ApiError(400, "host_not_allowed", "This server does not answer to that host name.")
            await envelope(refused)(scope, receive, send)
            return
        await self.app(scope, receive, send)


class RequestGuard:
    """Refuses a foreign origin, another media type or a large body, and answers unexpected failures.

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
            # Not raised again after the response has started: the server would log the traceback.
            log_failure(exc)
            if not started:
                await envelope(internal_error())(scope, receive, send)

    async def _checked(self, scope: Scope, receive: Receive, send: Send) -> None:
        refused = _refuse_post(Headers(scope=scope)) if scope["method"] == "POST" else None
        if refused is not None:
            await envelope(refused)(scope, receive, send)
            return
        await _pass_limited(self.app, scope, receive, send)


class PreflightLimit:
    """Applies the body limit to ``OPTIONS``. The CORS middleware answers a preflight before ``RequestGuard``."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] == "OPTIONS":
            await _pass_limited(self.app, scope, receive, send)
        else:
            await self.app(scope, receive, send)


def _refuse_post(headers: Headers) -> ApiError | None:
    # CORS only hides the response. A page elsewhere could still send the request.
    foreign = not set(headers.getlist("origin")) <= set(ALLOWED_ORIGINS)
    if foreign or "cross-site" in (value.strip().lower() for value in headers.getlist("sec-fetch-site")):
        return ApiError(400, "origin_not_allowed", "This origin may not send that request.")
    types = [value.split(";")[0].strip().lower() for value in headers.getlist("content-type")]
    if types != ["application/json"]:
        return ApiError(415, "unsupported_media_type", "The request body must be application/json.")
    return None


async def _pass_limited(app: ASGIApp, scope: Scope, receive: Receive, send: Send) -> None:
    """Read the body, then pass the request on. Refuse a body that declares too much, or that turns out too long."""
    too_large = envelope(
        ApiError(413, "payload_too_large", f"The request body may not exceed {MAX_BODY_BYTES} bytes.")
    )
    if _declared_length(Headers(scope=scope)) > MAX_BODY_BYTES:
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
    await app(scope, _replay(bytes(body), receive), send)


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
