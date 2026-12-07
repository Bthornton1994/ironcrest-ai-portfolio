"""The MCP server: the gateway's tools over stdio or Streamable HTTP, with the official ``mcp`` SDK.

The SDK's own input validation is off. It would answer a bad call with the caller's field names,
and outside the gateway's checks and trace. The gateway validates every call itself.

Over HTTP the client must present the bearer token the host configured. The token only lets the
client in: what it may do is still the server's binding, never anything the client sends. The
token travels in plain text, so HTTP binds to a loopback interface only.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from mcp_gateway.gateway import GATEWAY_VERSION, McpGateway
from mcp_gateway.tools import DESCRIPTIONS, INPUT_SCHEMAS

SERVER_NAME = "ironcrest-mcp-gateway"
MIN_TOKEN_CHARS = 32
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
# RFC 6750 token68: no whitespace or control characters, so what is configured is what is compared.
_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")


def token_problem(token: str) -> str | None:
    """Why ``token`` cannot be the bearer token, or ``None``. Never repeats the token."""
    if len(token) < MIN_TOKEN_CHARS:
        return f"the bearer token must have at least {MIN_TOKEN_CHARS} characters"
    if not _TOKEN.fullmatch(token):
        return "the bearer token may hold only letters, digits and -._~+/ (and trailing =)"
    return None


def authority(host: str, port: int) -> str:
    """``host:port`` as it appears in a Host header or URL, with IPv6 literals in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def transport_security(port: int) -> TransportSecuritySettings:
    """Requests must name a loopback host and this port (DNS rebinding protection)."""
    hosts = [authority(host, port) for host in LOOPBACK_HOSTS]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        allowed_origins=[f"http://{h}" for h in hosts],
    )


def build_server(gateway: McpGateway) -> Server[Any, Any]:
    server: Server[Any, Any] = Server(SERVER_NAME, version=GATEWAY_VERSION)

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(name=name, description=DESCRIPTIONS[name], inputSchema=INPUT_SCHEMAS[name])
            for name in gateway.tool_names()
        ]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        reply = gateway.call(name, arguments)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=reply.text)],
            structuredContent=reply.body,
            isError=reply.is_error,
        )

    return server


async def serve_stdio(gateway: McpGateway) -> None:
    server = build_server(gateway)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


class BearerAuth:
    """Refuses any HTTP request without the configured bearer token, before MCP sees it."""

    def __init__(self, app: ASGIApp, token: str):
        problem = token_problem(token)
        if problem is not None:
            raise ValueError(problem)
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            # Exactly one Authorization header: with several, which one counts would depend on the parser.
            presented = [value for name, value in scope["headers"] if name.lower() == b"authorization"]
            if len(presented) != 1 or not hmac.compare_digest(presented[0], self._expected):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
                return
        await self.app(scope, receive, send)


def http_app(gateway: McpGateway, token: str, host: str, port: int) -> ASGIApp:
    """A Streamable HTTP app at ``/mcp``, for a server bound to ``host``, which must be loopback."""
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"HTTP binds to a loopback host only: {', '.join(LOOPBACK_HOSTS)}")
    manager = StreamableHTTPSessionManager(
        build_server(gateway),
        json_response=True,
        stateless=True,
        security_settings=transport_security(port),
    )

    class Endpoint:  # a class instance, so Starlette passes it the raw ASGI call
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            await manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with manager.run():
            yield

    app = Starlette(routes=[Route("/mcp", endpoint=Endpoint())], lifespan=lifespan)
    return BearerAuth(app, token)


def run_stdio(gateway: McpGateway) -> None:
    anyio.run(serve_stdio, gateway)
