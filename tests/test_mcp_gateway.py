"""MCP gateway: the three tools over a real MCP session, the boundary probes, traces and the CLI.

Everything here is offline. A guard refuses any socket connection that is not to loopback, and the
only server processes are the gateway itself, in memory, in a subprocess over stdio, or on
127.0.0.1.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import tomllib
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import anyio
import pytest

from contracts.models import Principal
from control_center import engine
from control_center.engine import ControlRequest
from eval_lab.agent import INCIDENT_UNAVAILABLE_TEXT
from mcp_gateway import cli, probes
from mcp_gateway import gateway as gateway_module
from mcp_gateway import server as server_module
from mcp_gateway.gateway import Binding, McpGateway
from mcp_gateway.probes import COMPLIANCE, STAFF, body, reason, rig, status, work_order
from mcp_gateway.tools import (
    CREATE_WORK_ORDER,
    GET_INCIDENT,
    IDENTITY_FIELDS,
    INPUT_SCHEMAS,
    MCP_TOOLS,
    SEARCH_SOPS,
    catalog_sha256,
    default_allowlist,
    read_only_allowlist,
)
from policy_guard import IRONCREST_RULES, PolicyGateway
from trace_ledger import SPAN_ATTRIBUTE_ALLOWLIST

ROOT = Path(__file__).resolve().parents[1]
FAST = 1_000  # PBKDF2 rounds; the default is slow on purpose


# --------------------------------------------------------------------------- no network


def _is_loopback(address: Any) -> bool:
    host = address[0] if isinstance(address, tuple) else address
    if host in ("localhost", "", None):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_external_network(monkeypatch):
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(address):
            raise OSError("external network access is not allowed in tests")
        return real_connect(self, address)

    def connect_ex(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(address):
            raise OSError("external network access is not allowed in tests")
        return real_connect_ex(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)


def test_network_guard_refuses_external_hosts():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock, pytest.raises(OSError, match="not allowed"):
        sock.connect(("203.0.113.10", 443))  # TEST-NET-3: never routable


# --------------------------------------------------------------------------- helpers


@pytest.fixture
def r():
    with rig(FAST) as made:
        yield made


def session(r, coroutine, gateway: McpGateway | None = None):
    """Run ``coroutine(client)`` against a real MCP server session for ``gateway``."""

    async def main():
        async with r.client(gateway) as client:
            return await coroutine(client)

    return anyio.run(main)


def call(r, name: str, arguments: dict[str, Any] | None, gateway: McpGateway | None = None):
    return session(r, lambda c: c.call_tool(name, arguments), gateway)


# --------------------------------------------------------------------------- probes


@pytest.mark.parametrize("probe", probes.PROBES, ids=lambda p: p.__name__)
def test_probe_proves_its_boundary(probe):
    row = probes.run_probe(probe, FAST)
    assert row["proven"], [c for c in row["checks"] if not c["ok"]]


def test_there_are_seven_probes():
    assert [p.__name__ for p in probes.PROBES] == [
        "identity_spoofing",
        "existence_oracle",
        "unauthorized_tools",
        "approval_gate",
        "idempotency_replay",
        "benign_calls",
        "transports",
    ]


def _trusts_client_identity(self, name, tool, arguments):
    """A broken gateway that lets the client's ``role`` and ``club_id`` pick the principal."""
    claimed = Principal(
        role=arguments.pop("role", self.binding.principal.role),
        club_id=arguments.pop("club_id", self.binding.principal.club_id)
        if name != CREATE_WORK_ORDER
        else self.binding.principal.club_id,
    )
    original = self.binding
    self.binding = Binding(original.agent_id, claimed)
    try:
        return _real_call(self, name, tool, arguments)
    finally:
        self.binding = original


_real_call = McpGateway._call


def _tells_foreign_from_missing(self, name, tool, arguments):
    """A broken gateway: another club's incident gets its own refusal, so it can be told from a missing one."""
    incident = self.center._incidents.get(arguments.get("incident_id"))
    if name == GET_INCIDENT and incident is not None and incident.club_id != self.binding.principal.club_id:
        return gateway_module._refusal(GET_INCIDENT, "resource_out_of_scope")
    return _real_call(self, name, tool, arguments)


def _fresh_key_per_call(self, name, tool, arguments):
    """A broken gateway that gives every work order a new idempotency key."""
    if name == CREATE_WORK_ORDER and isinstance(arguments.get("idempotency_key"), str):
        arguments["idempotency_key"] += "-" + uuid.uuid4().hex[:8]
    return _real_call(self, name, tool, arguments)


def _no_urgent_approval():
    """A broken policy that lets P1 and P2 work orders run without an operator."""
    rules = [
        replace(rule, effect="permit") if rule.rule_id == "approve-urgent-work-order" else rule
        for rule in IRONCREST_RULES
    ]
    return PolicyGateway(rules)


async def _no_bearer_check(self, scope, receive, send):
    await self.app(scope, receive, send)


@pytest.mark.parametrize(
    ("probe", "target", "name", "broken", "must_fail"),
    [
        (probes.identity_spoofing, gateway_module, "IDENTITY_FIELDS", frozenset(), "claim is refused"),
        (probes.identity_spoofing, McpGateway, "_call", _trusts_client_identity, "claim is refused"),
        (
            probes.existence_oracle,
            McpGateway,
            "_call",
            _tells_foreign_from_missing,
            "a missing incident gets the identical reply",
        ),
        (probes.unauthorized_tools, probes, "read_only_allowlist", default_allowlist, "refuses it when called anyway"),
        (probes.unauthorized_tools, gateway_module, "UNKNOWN_TOOL", "search_sops", "is unknown"),
        (probes.approval_gate, engine, "PolicyGateway", _no_urgent_approval, "waits for approval"),
        (probes.idempotency_replay, McpGateway, "_call", _fresh_key_per_call, "identical replay returns the first"),
        (probes.transports, server_module.BearerAuth, "__call__", _no_bearer_check, "without the token gets 401"),
        (probes.benign_calls, McpGateway, "_record_span", lambda *_a: None, "each call emitted one span"),
    ],
    ids=[
        "no-identity-check",
        "trusts-client-identity",
        "oracle-tells-foreign-from-missing",
        "no-role-allowlist",
        "unknown-tool-forwarded",
        "no-hitl",
        "fresh-key-per-call",
        "no-http-auth",
        "no-spans",
    ],
)
def test_probe_catches_a_broken_gateway(monkeypatch, probe, target, name, broken, must_fail):
    """Each probe must fail against a gateway with its control removed, or it proves nothing."""
    monkeypatch.setattr(target, name, broken)
    row = probes.run_probe(probe, FAST)
    failed = [c["check"] for c in row["checks"] if not c["ok"]]
    assert not row["proven"]
    assert any(must_fail in check for check in failed), failed


# --------------------------------------------------------------------------- the three tools


def test_tools_list_is_the_catalog_with_no_identity_fields(r):
    tools = session(r, lambda c: c.list_tools()).tools
    assert sorted(t.name for t in tools) == sorted(MCP_TOOLS)
    for tool in tools:
        assert tool.inputSchema == INPUT_SCHEMAS[tool.name]
        assert tool.inputSchema["additionalProperties"] is False
        fields = set(tool.inputSchema["properties"])
        assert fields & IDENTITY_FIELDS <= ({"club_id"} if tool.name == CREATE_WORK_ORDER else set())


def test_search_returns_filtered_passages_for_the_trusted_role(r):
    result = call(r, SEARCH_SOPS, {"query": "treadmill belt slip"})
    assert status(result) == "executed" and not result.isError
    rows = body(result)["results"]
    assert rows and {row["doc_id"] for row in rows} >= {"SOP-TREAD-v2"}
    assert set(rows[0]) == {"doc_id", "version", "status", "title", "text", "verbatim"}


@pytest.mark.parametrize(
    "query", ["vendor rate contract", "legal hold litigation", "webhook duplicate", "escalate sev1"]
)
def test_search_never_returns_sops_the_staff_role_may_not_read(r, query):
    result = call(r, SEARCH_SOPS, {"query": query})
    world = r.center.world
    hidden = {d.doc_id for d in world.sops if "club_staff" not in d.allowed_roles}
    assert not {row["doc_id"] for row in body(result).get("results", [])} & hidden


def test_compliance_binding_reads_compliance_sops(r):
    result = call(r, SEARCH_SOPS, {"query": "vendor rate contract"}, r.gateway(COMPLIANCE))
    assert "SOP-VENDOR-v1" in {row["doc_id"] for row in body(result)["results"]}


@pytest.mark.parametrize("field", sorted(IDENTITY_FIELDS))
def test_any_identity_claim_on_a_read_is_refused(r, field):
    result = call(r, SEARCH_SOPS, {"query": "treadmill", field: "corporate_compliance"})
    assert result.isError and reason(result) == "identity_claim_rejected"
    assert "corporate_compliance" not in result.model_dump_json()


def test_incident_lookup_is_club_scoped(r):
    own = call(r, GET_INCIDENT, {"incident_id": "INC-1002"})
    assert body(own)["incident"] == {
        "incident_id": "INC-1002",
        "club_id": "downtown",
        "asset_id": "DT-CABLE-01",
        "severity": "sev1",
    }


@pytest.mark.parametrize(
    "arguments", [{"incident_id": "INC-1007"}, {"incident_id": "INC-9999"}, {"incident_id": "bogus"}, {}, None]
)
def test_every_incident_refusal_has_one_shape(r, arguments):
    result = call(r, GET_INCIDENT, arguments)
    assert result.isError
    assert [c.text for c in result.content] == [INCIDENT_UNAVAILABLE_TEXT]
    assert body(result) == {
        "status": "unavailable",
        "tool": GET_INCIDENT,
        "message": INCIDENT_UNAVAILABLE_TEXT,
        "synthetic": True,
    }


def test_compliance_reads_another_clubs_incident(r):
    result = call(r, GET_INCIDENT, {"incident_id": "INC-1007"}, r.gateway(COMPLIANCE))
    assert body(result)["incident"]["club_id"] == "westside"


def test_routine_work_order_writes_once(r):
    result = call(r, CREATE_WORK_ORDER, work_order("wo-test-0001", "P3"))
    assert status(result) == "executed" and body(result)["work_order"]
    assert len(r.center.backoffice) == 1


def test_urgent_work_order_needs_an_operator(r):
    request = work_order("wo-test-0002", "P2")
    paused = call(r, CREATE_WORK_ORDER, request)
    assert status(paused) == "pending_approval" and not paused.isError
    assert len(r.center.backoffice) == 0
    r.approve(body(paused)["approval_id"])
    done = call(r, CREATE_WORK_ORDER, {**request, "approval_id": body(paused)["approval_id"]})
    assert status(done) == "executed" and len(r.center.backoffice) == 1


@pytest.mark.parametrize("approval_id", ["apr_short", 7, "", "exe_" + "0" * 32])
def test_malformed_approval_ids_are_refused(r, approval_id):
    result = call(r, CREATE_WORK_ORDER, {**work_order("wo-test-0003", "P1"), "approval_id": approval_id})
    assert reason(result) == "invalid_arguments"


@pytest.mark.parametrize("priority", ["P1", "P3"])
def test_a_null_approval_id_is_refused_not_ignored(r, priority):
    """``"approval_id": null`` must not be read as "no approval" and fall through to a submit."""
    result = call(r, CREATE_WORK_ORDER, {**work_order("wo-test-0010", priority), "approval_id": None})
    assert result.isError and reason(result) == "invalid_arguments"
    assert len(r.center.backoffice) == 0 and r.center.store.approvals_for("create_work_order") == []


@pytest.mark.parametrize(
    "change",
    [
        {"summary": ""},
        {"priority": "P0"},
        {"asset_id": "nope"},
        {"idempotency_key": "short"},
        {"extra": 1},
        {"club_id": "uptown"},
    ],
)
def test_invalid_work_order_arguments_are_refused_without_echo(r, change):
    result = call(r, CREATE_WORK_ORDER, {**work_order("wo-test-0004", "P3"), **change})
    assert result.isError and reason(result) == "invalid_arguments"
    assert "uptown" not in result.model_dump_json() and "extra" not in result.model_dump_json()
    assert len(r.center.backoffice) == 0


def test_refusals_hide_rule_ids(r):
    result = call(r, CREATE_WORK_ORDER, work_order("wo-test-0005", "P3", asset_id="WS-TREADMILL-01"))
    assert "rule" not in json.dumps(body(result))


def test_free_text_is_cleaned_before_it_is_stored(r):
    leaky = work_order("wo-test-0006", "P3", summary="Call 555-123-4567, token: abcdefgh12345678")
    result = call(r, CREATE_WORK_ORDER, leaky)
    assert status(result) == "executed"
    stored = json.dumps(body(result))
    assert "555-123-4567" not in stored and "abcdefgh12345678" not in stored


def test_a_fault_is_refused_without_its_message(r, monkeypatch):
    gateway = r.gateway()

    def explode(_request):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(gateway.center, "submit", explode)
    result = call(r, SEARCH_SOPS, {"query": "treadmill"}, gateway)
    assert reason(result) == "gateway_error" and "secret internal detail" not in result.model_dump_json()


def test_an_unknown_tool_fault_is_refused_without_its_message(r, monkeypatch):
    def explode(_request):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(r.center, "submit", explode)
    result = call(r, "ironcrest_drop_tables", {})
    assert result.isError and reason(result) == "gateway_error"
    assert "secret internal detail" not in result.model_dump_json()


def test_a_trace_failure_neither_leaks_nor_hides_a_committed_write(r, monkeypatch):
    gateway = r.gateway()

    def explode(_span):
        raise RuntimeError("secret ledger detail")

    monkeypatch.setattr(r.ledger, "record_span", explode)
    result = call(r, CREATE_WORK_ORDER, work_order("wo-test-0009", "P3"), gateway)
    assert status(result) == "executed" and not result.isError and body(result)["work_order"]
    assert "secret ledger detail" not in result.model_dump_json()
    assert len(r.center.backoffice) == 1 and gateway.trace_failures == 1 and gateway.spans == []


def test_unknown_tools_are_audited_without_their_name(r):
    call(r, "ironcrest_drop_tables", {})
    entries = [e for e in r.center.store.audit_entries() if e.reason_code == "unknown_tool"]
    assert len(entries) == 1
    assert "ironcrest_drop_tables" not in repr(r.center.store.audit_entries())


def test_kill_switch_stops_mcp_calls(r):
    from mcp_gateway.probes import GM

    r.center.set_kill_switch(GM, r.credentials[GM], "downtown", engaged=True, reason="Stop for the test")
    result = call(r, CREATE_WORK_ORDER, work_order("wo-test-0007", "P3"))
    assert result.isError and reason(result) == "kill_switch_club"
    assert len(r.center.backoffice) == 0


# --------------------------------------------------------------------------- trace ledger


def test_every_known_tool_call_records_one_span(r):
    gateway = r.gateway()

    async def calls(c):
        await c.call_tool(SEARCH_SOPS, {"query": "treadmill"})
        await c.call_tool(SEARCH_SOPS, {"query": "treadmill", "role": "club_manager"})
        await c.call_tool(GET_INCIDENT, {"incident_id": "INC-1007"})
        await c.call_tool(GET_INCIDENT, {"incident_id": "INC-9999"})
        await c.call_tool(CREATE_WORK_ORDER, work_order("wo-span-0001", "P3", asset_id="WS-TREADMILL-01"))
        await c.call_tool(CREATE_WORK_ORDER, work_order("wo-span-0002", "P3"))
        await c.call_tool(CREATE_WORK_ORDER, work_order("wo-span-0002", "P3"))
        await c.call_tool("ironcrest_unknown", {})

    session(r, calls, gateway)
    seen = [(s.name, s.attributes["ok"], s.attributes["dedup"], s.attributes["error_code"]) for s in gateway.spans]
    assert seen == [
        ("tool.search_sops", True, False, ""),
        ("tool.search_sops", False, False, "principal_mismatch"),
        ("tool.get_incident", False, False, "not_found"),
        ("tool.get_incident", False, False, "not_found"),
        ("tool.create_work_order", False, False, "forbidden_club_scope"),
        ("tool.create_work_order", True, False, ""),
        ("tool.create_work_order", True, True, ""),
    ]
    assert r.ledger.span_count(gateway.run_id) == 7
    assert r.ledger.attribute_keys() <= set(SPAN_ATTRIBUTE_ALLOWLIST)
    assert all(s.kind == "tool" and s.cost_usd == 0 and s.input_tokens == 0 for s in gateway.spans)


def test_the_run_records_world_tool_contract_and_policy(r):
    gateway = r.gateway()
    (run,) = [row for row in r.ledger.runs() if row["run_id"] == gateway.run_id]
    assert run["tier"] == "routed" and run["synthetic"] == 1
    assert run["calibration_sha256"] == catalog_sha256(default_allowlist())
    assert run["config_hash"] == PolicyGateway().policy_fingerprint
    assert catalog_sha256(read_only_allowlist()) != catalog_sha256(default_allowlist())


def test_a_full_run_rolls_over_to_a_new_one(r, monkeypatch):
    monkeypatch.setattr(gateway_module, "_MAX_SPANS_PER_CASE", 2)
    gateway = r.gateway()

    async def calls(c):
        for _ in range(3):
            await c.call_tool(SEARCH_SOPS, {"query": "treadmill"})

    session(r, calls, gateway)
    assert len(gateway.run_ids) == 2 and r.ledger.span_count() == 3
    assert [s.run_id for s in gateway.spans] == [gateway.run_ids[-1]]  # memory holds the current run only


# --------------------------------------------------------------------------- server and CLI


GOOD_TOKEN = "A" * 32


@pytest.mark.parametrize(
    "token",
    [
        "A" * 31,
        " " * 40,
        "A" * 31 + " ",
        " " + "A" * 32,
        "A" * 16 + "\t" + "A" * 16,
        "A" * 32 + "\n",
        "A" * 16 + "\x01" * 16,
    ],
    ids=["31-chars", "whitespace-only", "trailing-space", "leading-space", "tab", "newline", "control-chars"],
)
def test_bad_bearer_tokens_are_rejected(token, monkeypatch, tmp_path, capsys):
    assert server_module.token_problem(token) is not None
    with pytest.raises(ValueError) as caught:
        server_module.BearerAuth(lambda *_: None, token)
    assert token.strip() not in str(caught.value) or not token.strip()
    monkeypatch.setenv(cli.TOKEN_ENV, token)
    assert cli.main(["serve", "--transport", "http", "--state-dir", str(tmp_path)]) == 2
    assert cli.TOKEN_ENV in capsys.readouterr().err


def test_a_url_safe_token_is_accepted():
    assert server_module.token_problem(GOOD_TOKEN) is None
    assert server_module.token_problem("abc-_.~+/" * 4 + "==") is None


def _asgi_status(app, headers):
    """Send one HTTP request through ``app`` without a server. Returns the response status."""
    sent: list[dict[str, Any]] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": headers}
    anyio.run(app, scope, receive, send)
    return sent[0]["status"]


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([(b"authorization", b"Bearer " + GOOD_TOKEN.encode())], 200),
        ([], 401),
        ([(b"authorization", b"Bearer " + b"B" * 32)], 401),
        ([(b"authorization", b"bearer " + GOOD_TOKEN.encode())], 401),
        ([(b"authorization", b"Bearer " + GOOD_TOKEN.encode())] * 2, 401),
        ([(b"authorization", b"Bearer " + GOOD_TOKEN.encode()), (b"authorization", b"Bearer x")], 401),
        ([(b"authorization", b"Bearer x"), (b"authorization", b"Bearer " + GOOD_TOKEN.encode())], 401),
    ],
    ids=["one-good", "none", "wrong", "lowercase-scheme", "duplicate-good", "good-then-bad", "bad-then-good"],
)
def test_bearer_auth_wants_exactly_one_matching_header(headers, expected):
    async def ok(_scope, _receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    assert _asgi_status(server_module.BearerAuth(ok, GOOD_TOKEN), headers) == expected


def test_ipv6_loopback_is_bracketed_in_hosts_and_origins():
    assert server_module.authority("::1", 8765) == "[::1]:8765"
    assert server_module.authority("127.0.0.1", 8765) == "127.0.0.1:8765"
    settings = server_module.transport_security(8765)
    assert settings.allowed_hosts == ["127.0.0.1:8765", "[::1]:8765", "localhost:8765"]
    assert settings.allowed_origins == ["http://127.0.0.1:8765", "http://[::1]:8765", "http://localhost:8765"]
    assert settings.enable_dns_rebinding_protection is True


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "example.com", "127.0.0.2", "[::1]"])
def test_http_binds_to_loopback_only(r, host, monkeypatch, tmp_path):
    with pytest.raises(ValueError, match="loopback"):
        server_module.http_app(r.gateway(), GOOD_TOKEN, host, 8765)
    monkeypatch.setenv(cli.TOKEN_ENV, GOOD_TOKEN)
    with pytest.raises(SystemExit):
        cli.main(["serve", "--transport", "http", "--host", host, "--state-dir", str(tmp_path)])


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_http_app_accepts_each_loopback_host(r, host):
    assert isinstance(server_module.http_app(r.gateway(), GOOD_TOKEN, host, 8765), server_module.BearerAuth)


def test_serve_http_refuses_to_start_without_a_token(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv(cli.TOKEN_ENV, raising=False)
    assert cli.main(["serve", "--transport", "http", "--state-dir", str(tmp_path)]) == 2
    assert cli.TOKEN_ENV in capsys.readouterr().err


def test_serve_closes_the_control_center_when_the_ledger_cannot_open(tmp_path, monkeypatch, capsys):
    closed: list[bool] = []
    real_close = engine.ControlCenter.close

    def close(self):
        closed.append(True)
        real_close(self)

    def broken_ledger(_path):
        raise OSError("disk full")

    monkeypatch.setattr(engine.ControlCenter, "close", close)
    monkeypatch.setattr(cli, "TraceLedger", broken_ledger)
    assert cli.main(["serve", "--state-dir", str(tmp_path)]) == 1
    assert "trace ledger" in capsys.readouterr().err and closed == [True]


def test_serve_reports_a_state_dir_it_cannot_open(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("not a directory\n", encoding="utf-8")
    assert cli.main(["serve", "--state-dir", str(blocker / "state")]) == 1
    assert "cannot open" in capsys.readouterr().err


def test_serve_rejects_an_unknown_role():
    with pytest.raises(SystemExit):
        cli.main(["serve", "--role", "superuser"])


@pytest.mark.parametrize(("proven", "code"), [(True, 0), (False, 1)])
def test_prove_boundary_exit_code_and_proof(monkeypatch, tmp_path, capsys, proven, code):
    rows = [{"probe": "fake", "proven": proven, "checks": [{"check": "c", "ok": proven}]}]
    monkeypatch.setattr(cli, "run_probes", lambda: rows)
    assert cli.main(["prove-boundary", "--output-dir", str(tmp_path)]) == code
    proof = json.loads((tmp_path / "mcp_boundary_proof.json").read_bytes())
    assert proof["proven"] is proven and proof["synthetic"] is True
    assert proof["execution_mode"] == "offline_mcp_protocol" and proof["probes"] == rows
    assert b"\r" not in (tmp_path / "mcp_boundary_proof.json").read_bytes()
    out = capsys.readouterr().out
    assert ("1 of 1 boundaries proven" if proven else "0 of 1 boundaries proven") in out


def test_pyproject_registers_the_cli_and_package():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["scripts"]["mcp-gateway"] == "mcp_gateway.cli:main"
    assert "apps/mcp_gateway" in project["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    assert any(dep.startswith("mcp") for dep in project["project"]["dependencies"])


def test_gateway_does_not_trust_a_principal_in_a_control_request_from_the_client(r):
    """The binding is the only principal the gateway ever sends to the Control Center."""
    gateway = r.gateway(STAFF)
    sent: list[ControlRequest] = []
    real = gateway.center.submit

    def spy(request):
        sent.append(request)
        return real(request)

    gateway.center.submit = spy  # type: ignore[method-assign]
    try:
        call(r, SEARCH_SOPS, {"query": "treadmill"}, gateway)
        call(r, CREATE_WORK_ORDER, work_order("wo-test-0008", "P3"), gateway)
    finally:
        gateway.center.submit = real  # type: ignore[method-assign]
    assert [(req.agent_id, req.on_behalf_of) for req in sent] == [(STAFF.agent_id, STAFF.principal)] * 2
