"""The MCP server: the gateway's tools over stdio or Streamable HTTP, with the official ``mcp`` SDK.

The SDK's own input validation is off. It would answer a bad call with the caller's field names,
and outside the gateway's checks and trace. The gateway validates every call itself.

Over HTTP the client must present the bearer token the host configured. The token only lets the
client in: what it may do is still the server's binding, never anything the client sends.
"""

from __future__ import annotations

import hmac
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
        if len(token) < MIN_TOKEN_CHARS:
            raise ValueError(f"the bearer token must have at least {MIN_TOKEN_CHARS} characters")
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            presented = dict(scope["headers"]).get(b"authorization", b"")
            if not hmac.compare_digest(presented, self._expected):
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
    """A Streamable HTTP app at ``/mcp``. Requests must name this host and port (DNS rebinding)."""
    hosts = sorted({f"{host}:{port}", f"127.0.0.1:{port}", f"localhost:{port}"})
    manager = StreamableHTTPSessionManager(
        build_server(gateway),
        json_response=True,
        stateless=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts,
            allowed_origins=[f"http://{h}" for h in hosts],
        ),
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
