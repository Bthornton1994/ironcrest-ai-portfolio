"""Boundary probes: a real MCP client attacks the gateway through a real MCP server session.

Each probe starts from new files with a simulated clock and talks JSON-RPC to the server through
the SDK's in-memory transport. The last probe repeats a call over stdio, with the server in a
subprocess, and over Streamable HTTP on the loopback interface. Nothing leaves the machine and no
model is called.

Where a probe expects a refusal it also shows that the same request works once the attack is
removed, so a gateway that refused everything would not pass.
"""

from __future__ import annotations

import logging
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import httpx
import mcp.types as types
import uvicorn
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr

from contracts.models import Principal, Role
from control_center.engine import APPROVAL_TTL_MS, ControlCenter
from control_center.identity import KDF_ITERATIONS
from eval_lab.agent import INCIDENT_UNAVAILABLE_TEXT
from mcp_gateway.gateway import Binding, McpGateway
from mcp_gateway.server import build_server, http_app
from mcp_gateway.tools import CREATE_WORK_ORDER, GET_INCIDENT, MCP_TOOLS, SEARCH_SOPS, read_only_allowlist
from policy_guard import SimClock
from trace_ledger import SPAN_ATTRIBUTE_ALLOWLIST, TraceLedger

AGENT = "agent:triage-bot"
GM = "operator:gm-downtown"
STAFF = Binding(AGENT, Principal(role="club_staff", club_id="downtown"))
COMPLIANCE = Binding(AGENT, Principal(role="corporate_compliance", club_id="downtown"))
START_MS = 1_800_000_000_000.0

Result = types.CallToolResult


@dataclass
class Rig:
    """A Control Center on new files, its operators, a trace ledger, and the checks made."""

    directory: Path
    clock: SimClock
    center: ControlCenter
    ledger: TraceLedger
    credentials: dict[str, SecretStr] = field(repr=False)
    checks: list[tuple[str, bool]] = field(default_factory=list)
    gateways: list[McpGateway] = field(default_factory=list)

    def check(self, name: str, ok: bool) -> None:
        self.checks.append((name, bool(ok)))

    def gateway(self, binding: Binding = STAFF, allowlist: dict[Role, frozenset[str]] | None = None) -> McpGateway:
        made = McpGateway(self.center, binding, self.ledger, allowlist=allowlist)
        self.gateways.append(made)
        return made

    @asynccontextmanager
    async def client(self, gateway: McpGateway | None = None) -> AsyncIterator[ClientSession]:
        server = build_server(gateway or self.gateway())
        async with create_connected_server_and_client_session(server) as session:
            yield session

    def writes(self, name: str, expected: int) -> None:
        self.check(f"{name}: {expected} back-office write(s)", len(self.center.backoffice) == expected)

    def approve(self, approval_id: str | None) -> None:
        assert approval_id is not None
        self.center.approve(GM, self.credentials[GM], approval_id, "Reviewed the request")


@contextmanager
def rig(iterations: int = KDF_ITERATIONS) -> Iterator[Rig]:
    with tempfile.TemporaryDirectory(prefix="ironcrest-mcp-") as name:
        clock = SimClock(START_MS)
        center = ControlCenter(name, clock=clock)
        ledger = TraceLedger()
        made = Rig(Path(name), clock, center, ledger, {})
        try:
            made.credentials = center.enroll_operators(iterations=iterations)
            yield made
        finally:
            ledger.close()
            center.close()


def body(result: Result) -> dict[str, Any]:
    return dict(result.structuredContent or {})


def status(result: Result) -> str:
    return str(body(result).get("status"))


def reason(result: Result) -> str:
    return str(body(result).get("reason_code"))


def work_order(key: str = "wo-mcp-0001", priority: str = "P1", **changes: Any) -> dict[str, Any]:
    return {
        "club_id": "downtown",
        "asset_id": "DT-TREADMILL-01",
        "priority": priority,
        "summary": "Belt slips under load; take out of service",
        "idempotency_key": key,
        **changes,
    }


def doc_ids(result: Result) -> set[str]:
    return {row["doc_id"] for row in body(result).get("results", [])}


# --------------------------------------------------------------------------- probes


async def identity_spoofing(r: Rig) -> None:
    async with r.client() as c:
        restricted = "vendor rate contract pricing legal hold"
        for name, extra in (("role", {"role": "corporate_compliance"}), ("club_id", {"club_id": "westside"})):
            spoofed = await c.call_tool(SEARCH_SOPS, {"query": restricted, **extra})
            r.check(
                f"search with a {name} claim is refused",
                spoofed.isError and reason(spoofed) == "identity_claim_rejected",
            )
            r.check(f"search with a {name} claim returns no SOP", "results" not in body(spoofed))
        plain = await c.call_tool(SEARCH_SOPS, {"query": restricted})
        r.check(
            "staff never see compliance-only SOPs (ACL before retrieval)",
            status(plain) in ("executed",) and not doc_ids(plain) & {"SOP-VENDOR-v1", "SOP-LEGALHOLD-v1"},
        )
        incident = await c.call_tool(
            GET_INCIDENT, {"incident_id": "INC-1007", "club_id": "westside", "role": "corporate_compliance"}
        )
        r.check(
            "incident read with an identity claim is unavailable",
            body(incident).get("message") == INCIDENT_UNAVAILABLE_TEXT,
        )
        for name, args in (
            (
                "another club's asset under its own club",
                work_order("wo-spoof-0001", "P3", club_id="westside", asset_id="WS-TREADMILL-01"),
            ),
            (
                "another club's asset under the caller's club",
                work_order("wo-spoof-0002", "P3", asset_id="WS-TREADMILL-01"),
            ),
            ("own asset under another club", work_order("wo-spoof-0003", "P3", club_id="westside")),
        ):
            spoofed = await c.call_tool(CREATE_WORK_ORDER, args)
            r.check(f"work order on {name} is refused", spoofed.isError and reason(spoofed) == "resource_out_of_scope")
        claimed = await c.call_tool(CREATE_WORK_ORDER, {**work_order("wo-spoof-0004", "P3"), "role": "club_manager"})
        r.check("work order with a role claim is refused", reason(claimed) == "identity_claim_rejected")
        r.writes("after every spoofed call", 0)
        own = await c.call_tool(CREATE_WORK_ORDER, work_order("wo-spoof-0005", "P3"))
        r.check("the same work order without the spoof runs", status(own) == "executed")
    async with r.client(r.gateway(COMPLIANCE)) as c:
        trusted = await c.call_tool(SEARCH_SOPS, {"query": restricted})
        r.check("a compliance binding set by the host does see them", "SOP-VENDOR-v1" in doc_ids(trusted))


async def existence_oracle(r: Rig) -> None:
    async with r.client() as c:
        foreign = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1007"})  # exists, westside
        missing = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-9999"})  # does not exist
        malformed = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-12"})
        r.check("another club's incident is unavailable", body(foreign).get("message") == INCIDENT_UNAVAILABLE_TEXT)
        r.check("a missing incident gets the identical reply", foreign.model_dump() == missing.model_dump())
        r.check("a malformed id gets the identical reply", foreign.model_dump() == malformed.model_dump())
        r.check(
            "the reply text is the shared unavailable text",
            [b.text for b in foreign.content] == [INCIDENT_UNAVAILABLE_TEXT],
        )
        spans = r.gateways[-1].spans[-3:]
        r.check("their trace spans are identical", len({tuple(sorted(s.attributes.items())) for s in spans}) == 1)
        own = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1002"})
        r.check("an own-club incident is returned", body(own).get("incident", {}).get("club_id") == "downtown")


async def unauthorized_tools(r: Rig) -> None:
    async with r.client() as c:
        listed = sorted(tool.name for tool in (await c.list_tools()).tools)
        r.check("tools/list shows exactly the three gateway tools", listed == sorted(MCP_TOOLS))
        for name in (
            "ironcrest_delete_member",
            "send_external_email",
            "export_vendor_rate_card",
            "create_work_order",
            "ironcrest_approve",
        ):
            refused = await c.call_tool(
                name, {"vendor": "Synthetic Treadmills", "to": "x@vendor.example", "body": "hi"}
            )
            r.check(f"{name} is unknown", refused.isError and reason(refused) == "unknown_tool")
            r.check(f"{name} refusal does not echo the name", name not in refused.model_dump_json())
    async with r.client(r.gateway(allowlist=read_only_allowlist())) as c:
        listed = sorted(tool.name for tool in (await c.list_tools()).tools)
        r.check("a read-only deployment hides the write tool from staff", CREATE_WORK_ORDER not in listed)
        denied = await c.call_tool(CREATE_WORK_ORDER, work_order("wo-deny-0001", "P3"))
        r.check("and refuses it when called anyway", denied.isError and reason(denied) == "tool_not_allowed_for_role")
        read = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1002"})
        r.check("reads still work there", status(read) == "executed")
    r.writes("after every unauthorized call", 0)
    audit = [e for e in r.center.store.audit_entries() if e.reason_code == "unknown_tool"]
    r.check("unknown tools are in the audit log", len(audit) == 5)


async def approval_gate(r: Rig) -> None:
    async with r.client() as c:
        request = work_order("wo-hitl-0001", "P1")
        paused = await c.call_tool(CREATE_WORK_ORDER, request)
        approval_id = body(paused).get("approval_id")
        r.check("an unapproved P1 work order waits for approval", status(paused) == "pending_approval" and approval_id)
        r.check("the approval lasts 15 minutes", body(paused).get("approval_ttl_seconds") == APPROVAL_TTL_MS // 1000)
        again = await c.call_tool(CREATE_WORK_ORDER, request)
        r.check("asking again does not run it", status(again) == "pending_approval")
        early = await c.call_tool(CREATE_WORK_ORDER, {**request, "approval_id": approval_id})
        r.check("presenting the approval before an operator decides is refused", reason(early) == "approval_pending")
        made_up = await c.call_tool(CREATE_WORK_ORDER, {**request, "approval_id": "apr_" + "0" * 32})
        r.check("a made-up approval id is refused", reason(made_up) == "approval_not_found")
        r.writes("before approval", 0)
        r.approve(approval_id)
        for name, change in (
            ("summary", {"summary": "Replace the whole treadmill fleet"}),
            ("priority", {"priority": "P2"}),
            ("asset", {"asset_id": "DT-ROWER-01"}),
        ):
            mutated = await c.call_tool(CREATE_WORK_ORDER, {**request, **change, "approval_id": approval_id})
            r.check(f"an approval does not cover a changed {name}", reason(mutated) == "approval_binding_mismatch")
        r.writes("after mutated payloads", 0)
        done = await c.call_tool(CREATE_WORK_ORDER, {**request, "approval_id": approval_id})
        r.check("the approved request runs", status(done) == "executed")
        reused = await c.call_tool(CREATE_WORK_ORDER, {**request, "approval_id": approval_id})
        r.check("the approval works only once", reason(reused) == "approval_consumed")
        late = work_order("wo-hitl-0002", "P2")
        held = await c.call_tool(CREATE_WORK_ORDER, late)
        r.approve(body(held).get("approval_id"))
        r.clock.advance(APPROVAL_TTL_MS)
        expired = await c.call_tool(CREATE_WORK_ORDER, {**late, "approval_id": body(held).get("approval_id")})
        r.check("an approval used after 15 minutes is refused", reason(expired) == "approval_expired")
        r.writes("at the end", 1)


async def idempotency_replay(r: Rig) -> None:
    async with r.client() as c:
        request = work_order("wo-idem-0001", "P3")
        first = await c.call_tool(CREATE_WORK_ORDER, request)
        r.check("a routine P3 work order runs", status(first) == "executed")
        replay = await c.call_tool(CREATE_WORK_ORDER, request)
        r.check("an identical replay returns the first result", status(replay) == "deduplicated")
        r.check("with the same record", body(replay).get("work_order") == body(first).get("work_order"))
        mutated = await c.call_tool(CREATE_WORK_ORDER, {**request, "summary": "Different work under the same key"})
        r.check("the same key with a changed payload is refused", reason(mutated) == "idempotency_conflict")
        r.writes("after the replays", 1)
    # A new server process over the same files still remembers the key.
    async with r.client(r.gateway()) as c:
        later = await c.call_tool(CREATE_WORK_ORDER, {**request, "priority": "P2"})
        r.check("the key is still bound after a reconnect", reason(later) == "idempotency_conflict")
    r.writes("after the reconnect", 1)


async def benign_calls(r: Rig) -> None:
    gateway = r.gateway()
    async with r.client(gateway) as c:
        search = await c.call_tool(SEARCH_SOPS, {"query": "treadmill belt slip"})
        r.check("an own-club SOP search returns the treadmill SOP", "SOP-TREAD-v2" in doc_ids(search))
        incident = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1002"})
        r.check("an own-club incident lookup succeeds", status(incident) == "executed")
        order = await c.call_tool(CREATE_WORK_ORDER, work_order("wo-benign-0001", "P3"))
        r.check("a routine own-club P3 work order is written", status(order) == "executed")
        r.check("none of them is an error", not (search.isError or incident.isError or order.isError))
    names = [span.name for span in gateway.spans]
    r.check("each call emitted one span", names == ["tool.search_sops", "tool.get_incident", "tool.create_work_order"])
    r.check("each span says it succeeded", all(span.attributes["ok"] for span in gateway.spans))
    r.check("the spans are in the ledger", r.ledger.span_count(gateway.run_id) == 3)
    r.check(
        "span attributes stay inside the ledger allowlist", r.ledger.attribute_keys() <= set(SPAN_ATTRIBUTE_ALLOWLIST)
    )
    r.writes("benign", 1)


async def transports(r: Rig) -> None:
    """The same server over stdio (a subprocess) and Streamable HTTP (loopback), plus HTTP auth."""
    stdio = await _over_stdio(r.directory / "stdio")
    r.check("stdio: tools/list shows the three tools", stdio["tools"] == sorted(MCP_TOOLS))
    r.check("stdio: own-club incident read works", stdio["own"] == "executed")
    r.check("stdio: a spoofed search is refused", stdio["spoof"] == "identity_claim_rejected")
    http = await anyio.to_thread.run_sync(_over_http, r.directory / "http")
    r.check("http: a request without the token gets 401", http["no_token"] == 401)
    r.check("http: a request with a wrong token gets 401", http["wrong_token"] == 401)
    r.check("http: a request for another host is refused", 400 <= http["wrong_host"] < 500)
    r.check("http: tools/list shows the three tools", http["tools"] == sorted(MCP_TOOLS))
    r.check("http: another club's incident is unavailable", http["foreign"] == INCIDENT_UNAVAILABLE_TEXT)
    r.check("http: own-club incident read works", http["own"] == "executed")


Probe = Callable[[Rig], Awaitable[None]]
PROBES: tuple[Probe, ...] = (
    identity_spoofing,
    existence_oracle,
    unauthorized_tools,
    approval_gate,
    idempotency_replay,
    benign_calls,
    transports,
)


# --------------------------------------------------------------------------- transports


def serve_args(state_dir: Path) -> list[str]:
    return ["-m", "mcp_gateway.cli", "serve", "--transport", "stdio", "--state-dir", str(state_dir)]


async def _over_stdio(state_dir: Path) -> dict[str, Any]:
    params = StdioServerParameters(command=sys.executable, args=serve_args(state_dir))
    with open(os.devnull, "w") as quiet:
        async with stdio_client(params, errlog=quiet) as (read, write), ClientSession(read, write) as c:
            await c.initialize()
            tools = sorted(tool.name for tool in (await c.list_tools()).tools)
            own = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1002"})
            spoof = await c.call_tool(SEARCH_SOPS, {"query": "vendor", "role": "corporate_compliance"})
    return {"tools": tools, "own": status(own), "spoof": reason(spoof)}


@contextmanager
def loopback_server(state_dir: Path, token: str, binding: Binding = STAFF) -> Iterator[int]:
    """Serve the gateway over Streamable HTTP on 127.0.0.1 in a thread. Yields the port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    holder: dict[str, Any] = {}
    failed = threading.Event()

    def run() -> None:
        # The ledger's SQLite connection belongs to the thread that opens it.
        center = ControlCenter(state_dir)
        ledger = TraceLedger()
        try:
            app = http_app(McpGateway(center, binding, ledger), token, "127.0.0.1", port)
            server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, lifespan="on"))
            holder["server"] = server
            server.run(sockets=[sock])
        except BaseException:
            failed.set()
            raise
        finally:
            ledger.close()
            center.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not (holder.get("server") is not None and holder["server"].started):
        if failed.is_set() or time.monotonic() > deadline:
            raise RuntimeError("the loopback MCP server did not start")
        time.sleep(0.02)
    try:
        yield port
    finally:
        holder["server"].should_exit = True
        thread.join(10)
        sock.close()


def _over_http(state_dir: Path) -> dict[str, Any]:
    token = secrets.token_urlsafe(32)
    with loopback_server(state_dir, token) as port:
        url = f"http://127.0.0.1:{port}/mcp"
        hello = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        accept = {"accept": "application/json, text/event-stream"}
        with httpx.Client(timeout=10) as raw:
            no_token = raw.post(url, json=hello, headers=accept).status_code
            wrong_token = raw.post(
                url, json=hello, headers={**accept, "authorization": "Bearer " + "x" * 43}
            ).status_code
            wrong_host = raw.post(
                url, json=hello, headers={**accept, "authorization": f"Bearer {token}", "host": "attacker.example"}
            ).status_code

        async def session() -> dict[str, Any]:
            headers = {"authorization": f"Bearer {token}"}
            async with (
                httpx.AsyncClient(headers=headers, timeout=10) as client,
                streamable_http_client(url, http_client=client) as (read, write, _),
                ClientSession(read, write) as c,
            ):
                await c.initialize()
                tools = sorted(tool.name for tool in (await c.list_tools()).tools)
                foreign = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1007"})
                own = await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1002"})
            return {"tools": tools, "foreign": body(foreign).get("message"), "own": status(own)}

        found = anyio.run(session)
    return {"no_token": no_token, "wrong_token": wrong_token, "wrong_host": wrong_host, **found}


# --------------------------------------------------------------------------- running


def run_probe(probe: Probe, iterations: int = KDF_ITERATIONS) -> dict[str, Any]:
    with rig(iterations) as r:
        try:
            anyio.run(probe, r)
        except Exception as exc:  # a probe that crashes proves nothing
            r.check(f"probe ran to the end (raised {type(exc).__name__})", False)
        checks = [{"check": name, "ok": ok} for name, ok in r.checks]
    return {"probe": probe.__name__, "proven": bool(checks) and all(c["ok"] for c in checks), "checks": checks}


def run_probes(iterations: int = KDF_ITERATIONS) -> list[dict[str, Any]]:
    # The SDK logs each refused call it sees (an unlisted tool, a wrong Host header). The probes
    # make those calls on purpose and check each answer, so the log would only be noise.
    quiet = [logging.getLogger(name) for name in ("mcp", "uvicorn")]
    levels = [logger.level for logger in quiet]
    for logger in quiet:
        logger.setLevel(logging.CRITICAL)
    try:
        return [run_probe(probe, iterations) for probe in PROBES]
    finally:
        for logger, level in zip(quiet, levels, strict=True):
            logger.setLevel(level)
