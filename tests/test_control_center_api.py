"""Slice C2a: the frozen ``/api/v1`` contract of the Agent Control Center, its guards and its proof access."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from httpx import Response
from pydantic import SecretStr

from control_center import cli, proofs
from control_center.engine import APPROVAL_TTL_MS, RECONCILE_GRACE_MS, ControlCenter
from control_center.identity import DEFAULT_OPERATORS, ControlRefused
from control_center.proofs import COMPLIANCE, GM, GM_WEST, Lab, lab
from control_center_api import proof as proof_module
from control_center_api import server
from control_center_api.app import create_app
from control_center_api.demo import seed_demo
from control_center_api.expected_checks import EXPECTED_CHECKS
from control_center_api.guards import ALLOWED_ORIGINS, MAX_BODY_BYTES
from eval_lab.runner import REPO_ROOT
from policy_guard import IRONCREST_RULES, POLICY_VERSION, PolicyRule, TransientError

FAST = 1_000  # PBKDF2 rounds; the default is slow on purpose
API = "/api/v1"
BASE = "http://127.0.0.1:8001"
JSON_TYPE = {"Content-Type": "application/json"}
NO_APPROVAL, NO_EXECUTION = f"apr_{'0' * 32}", f"exe_{'0' * 32}"
GETS = ("/health", "/overview", "/approvals", "/executions", "/audit", "/control-proof")
REASON = {"reason": "Reviewed the request"}


@pytest.fixture(scope="module")
def real_proof(tmp_path_factory: pytest.TempPathFactory) -> bytes:
    """What ``control-center prove-controls`` writes, with the git state pinned."""
    out = tmp_path_factory.mktemp("proof")
    rows = proofs.run_probes(FAST)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(cli, "run_probes", lambda: rows)
        mp.setattr(cli, "git_state", lambda: ("a" * 40, False))
        assert cli.main(["prove-controls", "--output-dir", str(out)]) == 0
    return (out / "control_proof.json").read_bytes()


@pytest.fixture
def proof_path(tmp_path: Path, real_proof: bytes) -> Path:
    path = tmp_path / "artifacts" / "c1-control-proof" / "control_proof.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(real_proof)
    return path


@pytest.fixture
def t() -> Iterator[Lab]:
    with lab(FAST) as made:
        yield made


@pytest.fixture
def client(t: Lab, proof_path: Path) -> TestClient:
    return _client(t, proof_path)


def _client(t: Lab, proof_path: Path, **kwargs: Any) -> TestClient:
    return TestClient(create_app(t.center, proof_path, **kwargs), base_url=BASE)


def _ok(response: Response) -> dict[str, Any]:
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["synthetic"] is True
    return body


def _get(client: TestClient, path: str, **params: Any) -> dict[str, Any]:
    return _ok(client.get(API + path, params=params))


def _assert_error(response: Response, status: int, code: str) -> None:
    body = response.json()
    assert (response.status_code, body["error"]["code"]) == (status, code), response.text
    assert set(body) == {"synthetic", "error"} and body["synthetic"] is True
    assert set(body["error"]) == {"code", "message"} and body["error"]["message"]
    for leak in ("Traceback", "site-packages", "icop_", ".sqlite", ".py", str(REPO_ROOT)):
        assert leak not in response.text


def _auth(t: Lab, operator_id: str = GM) -> dict[str, str]:
    return {"X-Operator-Id": operator_id, "X-Operator-Credential": t.credentials[operator_id].get_secret_value()}


def _order(key: str = "wo-api-0001", priority: str = "P1", **changes: Any) -> dict[str, Any]:
    arguments = {
        "club_id": "downtown", "asset_id": "DT-TREADMILL-01", "priority": priority, "summary": "Belt slips",
        "idempotency_key": key,
    }  # fmt: skip
    return {
        "agent_id": "agent:triage-bot", "caller_role": "club_staff", "caller_club_id": "downtown",
        "tool_name": "create_work_order", "arguments": arguments, **changes,
    }  # fmt: skip


def _submit(client: TestClient, body: dict[str, Any] | None = None) -> dict[str, Any]:
    return _ok(client.post(f"{API}/requests/submit", json=body or _order()))["outcome"]


def _pending(client: TestClient, body: dict[str, Any] | None = None) -> str:
    outcome = _submit(client, body)
    assert outcome["status"] == "pending_approval"
    return outcome["approval_id"]


def _fail(t: Lab, stage: str) -> None:
    def fault(at: str) -> None:
        if at == stage:
            raise TransientError("synthetic failure")

    t.center.fault = fault


def _dump(t: Lab) -> dict[str, list[str]]:
    """Every row and table in every database of the control center."""
    found = {}
    for path in sorted(t.directory.glob("*.sqlite")):
        db = sqlite3.connect(path)
        try:
            found[path.name] = list(db.iterdump())
        finally:
            db.close()
    assert found
    return found


def _secrets(t: Lab) -> list[str]:
    db = sqlite3.connect(t.directory / "control.sqlite")
    try:
        rows = db.execute("SELECT salt, credential_hash FROM operators").fetchall()
    finally:
        db.close()
    stored = [v.hex() if isinstance(v, bytes) else str(v) for row in rows for v in row]
    return stored + [c.get_secret_value() for c in t.credentials.values()]


# -------------------------------------------------------------------- contract


def test_the_fourteen_endpoints_are_the_frozen_contract(t: Lab, proof_path: Path) -> None:
    paths = create_app(t.center, proof_path).openapi()["paths"]
    assert {(method.upper(), path.removeprefix(API)) for path, item in paths.items() for method in item} == {
        ("GET", "/health"),
        ("GET", "/overview"),
        ("GET", "/approvals"),
        ("POST", "/approvals/{approval_id}/approve"),
        ("POST", "/approvals/{approval_id}/deny"),
        ("POST", "/approvals/{approval_id}/execute"),
        ("GET", "/executions"),
        ("POST", "/executions/{execution_id}/replay"),
        ("POST", "/executions/{execution_id}/reconcile"),
        ("POST", "/kill-switches/{scope}"),
        ("POST", "/budgets/{scope}"),
        ("GET", "/audit"),
        ("GET", "/control-proof"),
        ("POST", "/requests/submit"),
    }


def test_health(client: TestClient, t: Lab) -> None:
    assert _get(client, "/health") == {
        "synthetic": True,
        "status": "ok",
        "policy_version": POLICY_VERSION,
        "policy_fingerprint": t.center.gateway.policy_fingerprint,
        "proof_available": True,
    }


def test_overview_of_the_demo_state(client: TestClient, t: Lab) -> None:
    opened = t.center.store.audit_entries()[0].at_ms
    seed_demo(t.center)
    body = _get(client, "/overview")
    assert body["agents"] == ["agent:facilities-bot", "agent:triage-bot"]
    assert {(o["operator_id"], o["role"], o["club_id"]) for o in body["operators"]} == {
        (o.operator_id, o.role, o.club_id) for o in DEFAULT_OPERATORS
    }
    scopes = ["global", "downtown", "westside", "harbor"]
    assert [row["scope"] for row in body["kill_switches"]] == [row["scope"] for row in body["budgets"]] == scopes
    assert body["kill_switches"][0] == {
        "scope": "global", "engaged": False, "changed_by": None, "reason": "initial", "changed_at_ms": opened,
    }  # fmt: skip
    for row in body["budgets"]:
        assert row["remaining_micro_usd"] == row["cap_micro_usd"] - row["spent_micro_usd"]
        assert row["utilization_pct"] == round(100 * row["spent_micro_usd"] / row["cap_micro_usd"], 2)
    counts = body["counts"]
    assert counts.pop("audit_entries") == len(t.center.store.audit_entries())
    assert counts == {
        "approvals_pending": 2, "approvals_approved": 0, "approvals_denied": 0, "approvals_expired": 0,
        "approvals_consumed": 0, "executions_executing": 0, "executions_unknown": 1, "executions_dead_letter": 1,
        "executions_succeeded": 1, "backoffice_records": 2,
    }  # fmt: skip
    assert body["breaker_state"] == "closed"


def test_lists_are_filtered_and_paged(client: TestClient, t: Lab) -> None:
    seed_demo(t.center)
    assert _get(client, "/approvals")["total"] == 2
    (export,) = _get(client, "/approvals", tool_name="export_vendor_rate_card", status="pending")["items"]
    assert (export["caller_role"], export["caller_club_id"], export["target_club_id"]) == (
        "corporate_compliance", "downtown", "downtown",
    )  # fmt: skip
    assert _get(client, "/approvals", club_id="harbor")["items"] == []

    assert [e["status"] for e in _get(client, "/executions", club_id="harbor")["items"]] == ["unknown"]
    (dead,) = _get(client, "/executions", status="dead_letter")["items"]
    assert dead["target_club_id"] == "westside" and dead["attempts"] == 1 and dead["result"] is None

    everything = _get(client, "/audit", limit=200)
    seqs = [e["seq"] for e in everything["items"]]
    assert seqs == sorted(seqs, reverse=True) and len(seqs) == everything["total"]
    paged = [_get(client, "/audit", limit=5, offset=n)["items"] for n in range(0, len(seqs), 5)]
    assert [e["seq"] for page in paged for e in page] == seqs
    (email,) = _get(client, "/audit", event="policy_decision", outcome="forbid", tool_name="send_external_email")["items"]
    assert email["reason_code"] == "external_email_forbidden"
    beyond = _get(client, "/audit", offset=2**63 - 1)
    assert beyond["items"] == [] and beyond["total"] == len(seqs)


@pytest.mark.parametrize(
    ("path", "params"),
    [
        ("/approvals", {"status": "open"}),
        ("/approvals", {"club_id": "uptown"}),
        ("/approvals", {"tool_name": "x' OR 1=1 --"}),
        ("/approvals", {"limit": 0}),
        ("/executions", {"limit": 201}),
        ("/executions", {"offset": -1}),
        ("/audit", {"offset": 2**63}),
        ("/audit", {"event": "a b"}),
    ],
)
def test_invalid_queries_are_refused_without_an_echo(client: TestClient, path: str, params: dict[str, Any]) -> None:
    response = client.get(API + path, params=params)
    _assert_error(response, 422, "invalid_request")
    assert next(iter(params)) in response.json()["error"]["message"]
    assert "OR 1=1" not in response.text


def test_reads_write_nothing_even_when_an_approval_is_overdue(client: TestClient, t: Lab) -> None:
    approval_id = _pending(client)
    t.clock.advance(APPROVAL_TTL_MS)
    before = _dump(t)
    for path in GETS:
        _get(client, path)
    (item,) = _get(client, "/approvals", status="expired")["items"]
    assert (item["approval_id"], item["status"]) == (approval_id, "expired")
    assert _get(client, "/approvals", status="pending")["total"] == 0
    assert _get(client, "/overview")["counts"]["approvals_expired"] == 1
    assert _dump(t) == before


# ------------------------------------------------------------------- workflows


def test_approve_then_execute_once(client: TestClient, t: Lab) -> None:
    approval_id = _pending(client)
    (waiting,) = _get(client, "/approvals")["items"]
    assert waiting["status"] == "pending" and waiting["rule_ids"]
    assert waiting["expires_at_ms"] - waiting["created_at_ms"] == APPROVAL_TTL_MS
    assert waiting["decided_by"] is waiting["decision_reason"] is waiting["decided_at_ms"] is None
    execute = f"{API}/approvals/{approval_id}/execute"
    _assert_error(client.post(execute, json=_order()), 409, "approval_pending")

    t.clock.advance(1_000)
    approved = _ok(client.post(f"{API}/approvals/{approval_id}/approve", json=REASON, headers=_auth(t)))["approval"]
    assert (approved["status"], approved["decided_by"], approved["decision_reason"]) == ("approved", GM, REASON["reason"])
    assert approved["decided_at_ms"] == waiting["created_at_ms"] + 1_000
    again = client.post(f"{API}/approvals/{approval_id}/approve", json=REASON, headers=_auth(t))
    _assert_error(again, 409, "approval_approved")

    changed = _order()
    changed["arguments"]["summary"] = "Something else"
    _assert_error(client.post(execute, json=changed), 409, "approval_binding_mismatch")
    assert len(t.center.backoffice) == 0

    outcome = _ok(client.post(execute, json=_order()))["outcome"]
    assert (outcome["status"], outcome["approval_id"], outcome["result"]["ok"]) == ("executed", approval_id, True)
    _assert_error(client.post(execute, json=_order()), 409, "approval_consumed")
    assert _submit(client)["status"] == "deduplicated"
    assert len(t.center.backoffice) == 1

    (item,) = _get(client, "/executions")["items"]
    assert item["execution_id"] == outcome["execution_id"] and item["status"] == "succeeded"
    assert item["result"] == outcome["result"]["data"] and item["approval_id"] == approval_id
    (done,) = _get(client, "/approvals")["items"]
    assert done["status"] == "consumed" and done["decision_reason"] == REASON["reason"]


def test_deny(client: TestClient, t: Lab) -> None:
    approval_id = _pending(client)
    url = f"{API}/approvals/{approval_id}"
    denied = _ok(client.post(f"{url}/deny", json={"reason": "Not needed"}, headers=_auth(t)))["approval"]
    assert (denied["status"], denied["decided_by"], denied["decision_reason"]) == ("denied", GM, "Not needed")
    _assert_error(client.post(f"{url}/approve", json=REASON, headers=_auth(t)), 409, "approval_denied")
    _assert_error(client.post(f"{url}/execute", json=_order()), 409, "approval_denied")
    assert len(t.center.backoffice) == 0


def test_an_expired_approval_cannot_be_decided_or_used(client: TestClient, t: Lab) -> None:
    approval_id = _pending(client)
    t.clock.advance(APPROVAL_TTL_MS)
    url = f"{API}/approvals/{approval_id}"
    _assert_error(client.post(f"{url}/approve", json=REASON, headers=_auth(t)), 409, "approval_expired")
    _assert_error(client.post(f"{url}/execute", json=_order()), 409, "approval_expired")


def test_an_approval_is_refused_after_the_rules_change(client: TestClient, t: Lab, proof_path: Path) -> None:
    approval_id = _pending(client)
    t.approve(approval_id)
    for change, code in (
        ({"policy_version": "other"}, "policy_version_mismatch"),
        ({"rules": (*IRONCREST_RULES, PolicyRule("extra", "permit", "extra"))}, "policy_fingerprint_mismatch"),
    ):
        t.restart(**change)
        response = _client(t, proof_path).post(f"{API}/approvals/{approval_id}/execute", json=_order())
        _assert_error(response, 409, code)
    assert len(t.center.backoffice) == 0


def test_replay_a_dead_letter(client: TestClient, t: Lab) -> None:
    _fail(t, "before_write")
    failed = _submit(client, _order(priority="P3"))
    assert failed["status"] == "dead_lettered" and len(t.center.backoffice) == 0
    t.center.fault = None
    url = f"{API}/executions/{failed['execution_id']}"
    created = _get(client, "/executions")["items"][0]["created_at_ms"]
    t.clock.advance(5_000)
    _assert_error(client.post(f"{url}/reconcile", json=REASON, headers=_auth(t)), 409, "nothing_to_reconcile")
    body = _ok(client.post(f"{url}/replay", json=REASON, headers=_auth(t)))
    assert body["outcome"]["status"] == "executed"
    execution = body["execution"]
    assert (execution["status"], execution["attempts"], execution["created_at_ms"]) == ("succeeded", 2, created)
    assert execution["updated_at_ms"] == created + 5_000
    _assert_error(client.post(f"{url}/replay", json=REASON, headers=_auth(t)), 409, "not_dead_lettered")
    assert len(t.center.backoffice) == 1


def test_reconcile_an_unknown_write(client: TestClient, t: Lab) -> None:
    _fail(t, "after_write")
    unknown = _submit(client, _order(priority="P3"))
    assert unknown["status"] == "write_status_unknown" and len(t.center.backoffice) == 1
    t.center.fault = None
    url = f"{API}/executions/{unknown['execution_id']}"
    _assert_error(client.post(f"{url}/replay", json=REASON, headers=_auth(t)), 409, "write_status_unknown")
    body = _ok(client.post(f"{url}/reconcile", json=REASON, headers=_auth(t)))
    assert body["outcome"]["status"] == "executed" and body["execution"]["status"] == "succeeded"
    assert body["execution"]["result"] == body["outcome"]["result"]["data"]
    assert len(t.center.backoffice) == 1


def test_a_write_that_may_still_run_is_not_reconciled_early(client: TestClient, t: Lab) -> None:
    def die(_: str) -> None:
        raise proofs.ProcessDied

    t.center.fault = die
    with pytest.raises(proofs.ProcessDied):
        t.center.submit(proofs.work_order("wo-api-0001", priority="P3"))
    t.center.fault = None
    (item,) = _get(client, "/executions", status="executing")["items"]
    url = f"{API}/executions/{item['execution_id']}/reconcile"
    _assert_error(client.post(url, json=REASON, headers=_auth(t)), 409, "write_may_be_in_flight")
    t.clock.advance(RECONCILE_GRACE_MS)
    body = _ok(client.post(url, json=REASON, headers=_auth(t)))
    assert body["outcome"]["status"] == "dead_lettered" and body["execution"]["status"] == "dead_letter"


def test_kill_switches(client: TestClient, t: Lab) -> None:
    def switch(scope: str, engaged: bool, who: str) -> Response:
        return client.post(
            f"{API}/kill-switches/{scope}", json={"engaged": engaged, "reason": "Test stop"}, headers=_auth(t, who)
        )

    _assert_error(switch("global", True, GM), 403, "operator_not_authorized")
    _assert_error(switch("downtown", True, GM_WEST), 403, "operator_not_authorized")
    assert switch("uptown", True, GM).status_code == 422
    row = _ok(switch("downtown", True, GM))["kill_switch"]
    assert (row["scope"], row["engaged"], row["changed_by"], row["reason"]) == ("downtown", True, GM, "Test stop")
    _assert_error(client.post(f"{API}/requests/submit", json=_order()), 409, "kill_switch_club")
    assert _ok(switch("global", True, COMPLIANCE))["kill_switch"]["engaged"] is True
    _assert_error(client.post(f"{API}/requests/submit", json=_order()), 409, "kill_switch_global")
    assert _ok(switch("global", False, COMPLIANCE))["kill_switch"]["engaged"] is False
    assert _ok(switch("downtown", False, COMPLIANCE))["kill_switch"]["changed_by"] == COMPLIANCE
    assert _submit(client)["status"] == "pending_approval"


def test_budgets(client: TestClient, t: Lab) -> None:
    def cap(scope: str, usd: Any, who: str = COMPLIANCE) -> Response:
        return client.post(f"{API}/budgets/{scope}", json={"cap_usd": usd, "reason": "Test cap"}, headers=_auth(t, who))

    _assert_error(cap("downtown", 1, GM), 403, "operator_not_authorized")
    assert cap("uptown", 1).status_code == 422
    for bad in (-1, "lots", None):
        assert cap("global", bad).status_code == 422
    assert _submit(client, _order(priority="P3"))["status"] == "executed"
    row = _ok(cap("downtown", 0))["budget"]
    assert row["cap_micro_usd"] == row["remaining_micro_usd"] == 0 and row["spent_micro_usd"] > 0
    _assert_error(client.post(f"{API}/requests/submit", json=_order("wo-api-0002", "P3")), 409, "budget_exceeded_club")
    _ok(cap("downtown", 100))
    _ok(cap("global", 0))
    _assert_error(client.post(f"{API}/requests/submit", json=_order("wo-api-0002", "P3")), 409, "budget_exceeded_global")
    assert len(t.center.backoffice) == 1


def test_a_read_returns_its_result(client: TestClient) -> None:
    outcome = _submit(client, _order(tool_name="get_incident", arguments={"incident_id": "INC-1002"}))
    assert outcome["status"] == "executed" and outcome["execution_id"] is None
    assert outcome["result"]["data"]["incident_id"] == "INC-1002" and outcome["result"]["error"] is None


EMAIL = {"to": "someone@vendor.example", "subject": "Rates", "body": "hello"}


@pytest.mark.parametrize(
    ("changes", "status", "code"),
    [
        ({"agent_id": "agent:unknown"}, 404, "unknown_agent"),
        ({"tool_name": "drop_tables"}, 404, "unknown_tool"),
        ({"tool_name": "send_external_email", "arguments": EMAIL}, 403, "external_email_forbidden"),
        ({"caller_club_id": "westside"}, 403, "resource_out_of_scope"),
        (
            {"tool_name": "export_vendor_rate_card", "arguments": {"vendor": "Synthetic Treadmills"}},
            403,
            "restricted_export_forbidden",
        ),
        ({"arguments": {}}, 422, "invalid_arguments"),
        ({"caller_role": "admin"}, 422, "invalid_request"),
        ({"surprise": "icop_secret"}, 422, "invalid_request"),
        ({"arguments": "text"}, 422, "invalid_request"),
    ],
)
def test_refused_submissions(client: TestClient, t: Lab, changes: dict[str, Any], status: int, code: str) -> None:
    _assert_error(client.post(f"{API}/requests/submit", json=_order(**changes)), status, code)
    assert len(t.center.backoffice) == 0 and _get(client, "/approvals")["total"] == 0


def test_a_reused_key_with_other_arguments_is_a_conflict(client: TestClient) -> None:
    _submit(client, _order(priority="P3"))
    changed = _order(priority="P3")
    changed["arguments"]["summary"] = "Something else"
    _assert_error(client.post(f"{API}/requests/submit", json=changed), 409, "idempotency_conflict")


# -------------------------------------------------------------- authentication

OPERATOR_POSTS = (
    (f"/approvals/{NO_APPROVAL}/approve", REASON),
    (f"/approvals/{NO_APPROVAL}/deny", REASON),
    (f"/executions/{NO_EXECUTION}/replay", REASON),
    (f"/executions/{NO_EXECUTION}/reconcile", REASON),
    ("/kill-switches/global", {"engaged": True, **REASON}),
    ("/budgets/global", {"cap_usd": 1, **REASON}),
)


@pytest.mark.parametrize(("path", "body"), OPERATOR_POSTS)
def test_every_operator_action_needs_a_valid_credential(
    client: TestClient, t: Lab, path: str, body: dict[str, Any]
) -> None:
    good = _auth(t, COMPLIANCE)
    attempts: list[Any] = [
        {},
        {"X-Operator-Id": COMPLIANCE},
        {"X-Operator-Credential": good["X-Operator-Credential"]},
        {**good, "X-Operator-Credential": " "},
        {**good, "X-Operator-Credential": "icop_wrong"},
        {**good, "X-Operator-Id": GM},
        {**good, "X-Operator-Id": "agent:triage-bot"},
        {**good, "X-Operator-Id": "operator:nobody"},
        [*good.items(), ("X-Operator-Id", GM)],
        [*good.items(), ("X-Operator-Credential", "icop_other")],
    ]
    before = _get(client, "/overview")
    for headers in attempts:
        _assert_error(client.post(API + path, json=body, headers=headers), 401, "operator_authentication_failed")
    after = _get(client, "/overview")
    assert (after["kill_switches"], after["budgets"]) == (before["kill_switches"], before["budgets"])


def test_unknown_and_malformed_ids(client: TestClient, t: Lab) -> None:
    codes = ("approval_not_found", "approval_not_found", "execution_not_found", "execution_not_found")
    for (path, body), code in zip(OPERATOR_POSTS[:4], codes, strict=True):
        _assert_error(client.post(API + path, json=body, headers=_auth(t)), 404, code)
    _assert_error(client.post(f"{API}/approvals/{NO_APPROVAL}/execute", json=_order()), 404, "approval_not_found")


def test_managers_decide_for_their_own_club_only(client: TestClient, t: Lab) -> None:
    url = f"{API}/approvals/{_pending(client)}"
    for action in ("approve", "deny"):
        response = client.post(f"{url}/{action}", json=REASON, headers=_auth(t, GM_WEST))
        _assert_error(response, 403, "operator_not_authorized")
    _fail(t, "before_write")
    failed = _submit(client, _order("wo-api-0002", "P3"))["execution_id"]
    t.center.fault = None
    for action in ("replay", "reconcile"):
        response = client.post(f"{API}/executions/{failed}/{action}", json=REASON, headers=_auth(t, GM_WEST))
        _assert_error(response, 403, "operator_not_authorized")
    (item,) = _get(client, "/approvals")["items"]
    # A refused attempt is audited but is not the decision.
    assert item["status"] == "pending" and item["decision_reason"] is None


def test_a_rate_card_export_needs_compliance(client: TestClient, t: Lab) -> None:
    export = {
        "agent_id": "agent:triage-bot", "caller_role": "corporate_compliance", "caller_club_id": "downtown",
        "tool_name": "export_vendor_rate_card", "arguments": {"vendor": "Synthetic Treadmills"},
        "idempotency_key": "exp-api-0001",
    }  # fmt: skip
    url = f"{API}/approvals/{_pending(client, export)}"
    _assert_error(client.post(f"{url}/approve", json=REASON, headers=_auth(t)), 403, "operator_not_authorized")
    _ok(client.post(f"{url}/approve", json=REASON, headers=_auth(t, COMPLIANCE)))
    assert _ok(client.post(f"{url}/execute", json=export))["outcome"]["status"] == "executed"


@pytest.mark.parametrize("body", [{}, {"reason": ""}, {"reason": 1}, {"reason": "x", "by": GM}, []])
def test_a_decision_needs_a_valid_reason(client: TestClient, t: Lab, body: Any) -> None:
    approval_id = _pending(client)
    response = client.post(f"{API}/approvals/{approval_id}/approve", json=body, headers=_auth(t))
    _assert_error(response, 422, "invalid_request")
    assert _get(client, "/approvals")["items"][0]["status"] == "pending"


# ---------------------------------------------------------------------- guards


@pytest.mark.parametrize("origin", ALLOWED_ORIGINS)
def test_cors_allows_the_local_frontends(client: TestClient, origin: str) -> None:
    preflight = {
        "Origin": origin,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,x-operator-id,x-operator-credential",
    }
    for response in (
        client.get(f"{API}/health", headers={"Origin": origin}),
        client.options(f"{API}/requests/submit", headers=preflight),
        client.post(f"{API}/requests/submit", json=_order(), headers={"Origin": origin, "Sec-Fetch-Site": "same-site"}),
    ):
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == origin
        assert "access-control-allow-credentials" not in response.headers


@pytest.mark.parametrize(
    "origin", ["https://evil.example", "null", "http://localhost:5173", "https://localhost:5174", "http://localhost:5174.evil.example"]
)  # fmt: skip
def test_other_origins_are_rejected(client: TestClient, t: Lab, origin: str) -> None:
    before = _dump(t)
    read = client.get(f"{API}/overview", headers={"Origin": origin})
    preflight = client.options(
        f"{API}/kill-switches/global", headers={"Origin": origin, "Access-Control-Request-Method": "POST"}
    )
    _assert_error(preflight, 400, "cors_rejected")
    post = client.post(f"{API}/requests/submit", json=_order(), headers={"Origin": origin})
    _assert_error(post, 400, "origin_not_allowed")
    assert all("access-control-allow-origin" not in r.headers for r in (read, preflight, post))
    assert _dump(t) == before


def test_preflight_rejects_other_methods_and_headers(client: TestClient) -> None:
    base = {"Origin": ALLOWED_ORIGINS[0], "Access-Control-Request-Method": "POST"}
    for changes in ({"Access-Control-Request-Method": "DELETE"}, {"Access-Control-Request-Headers": "x-other"}):
        _assert_error(client.options(f"{API}/requests/submit", headers=base | changes), 400, "cors_rejected")


def test_cross_site_posts_are_refused_without_an_origin(client: TestClient, t: Lab) -> None:
    before = _dump(t)
    response = client.post(f"{API}/requests/submit", json=_order(), headers={"Sec-Fetch-Site": "cross-site"})
    _assert_error(response, 400, "origin_not_allowed")
    assert _dump(t) == before
    for site in ("same-origin", "same-site", "none"):
        assert client.post(f"{API}/requests/submit", json=_order(), headers={"Sec-Fetch-Site": site}).status_code == 200


@pytest.mark.parametrize("kind", [None, "text/plain", "application/x-www-form-urlencoded", "application/json2"])
def test_only_json_is_accepted(client: TestClient, kind: str | None) -> None:
    headers = {} if kind is None else {"Content-Type": kind}
    response = client.post(f"{API}/requests/submit", content=json.dumps(_order()), headers=headers)
    _assert_error(response, 415, "unsupported_media_type")


@pytest.mark.parametrize("content", [b"", b"{", b"\xff", b"[" * 4000])
def test_broken_json_is_refused(client: TestClient, content: bytes) -> None:
    response = client.post(f"{API}/requests/submit", content=content, headers=JSON_TYPE)
    code = {400: "bad_request", 422: "invalid_request"}[response.status_code]
    _assert_error(response, response.status_code, code)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost:5174", "LocalHost:8001", "[::1]:8001"])
def test_loopback_hosts_are_served(client: TestClient, host: str) -> None:
    assert client.get(f"{API}/health", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host", ["evil.example", "evil.example:8001", "testserver", "0.0.0.0:8001", "127.0.0.1.evil.example", "localhost@evil.example", "[::1", ""]
)  # fmt: skip
def test_other_hosts_are_refused(client: TestClient, t: Lab, host: str) -> None:
    before = _dump(t)
    preflight = {"Origin": ALLOWED_ORIGINS[0], "Access-Control-Request-Method": "POST"}
    for response in (
        client.get(f"{API}/overview", headers={"Host": host}),
        client.post(f"{API}/requests/submit", json=_order(), headers={"Host": host}),
        client.options(f"{API}/requests/submit", headers={"Host": host, **preflight}),
    ):
        _assert_error(response, 400, "host_not_allowed")
    assert _dump(t) == before


def test_two_host_headers_are_refused(client: TestClient) -> None:
    headers = [("Host", "127.0.0.1"), ("Host", "evil.example")]
    _assert_error(client.get(f"{API}/health", headers=headers), 400, "host_not_allowed")


def test_a_configured_host_is_served_beside_loopback(t: Lab, proof_path: Path) -> None:
    client = _client(t, proof_path, host="lab.internal")
    for host, status in (("Lab.Internal:8001", 200), ("localhost:8001", 200), ("evil.example", 400)):
        assert client.get(f"{API}/health", headers={"Host": host}).status_code == status


def test_unknown_addresses_and_methods(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json", f"{API}/nothing"):
        _assert_error(client.get(path), 404, "not_found")
    _assert_error(client.delete(f"{API}/overview"), 405, "method_not_allowed")


def _raw(
    t: Lab, proof_path: Path, method: str, headers: dict[str, str], chunks: list[bytes]
) -> tuple[int, dict[str, Any], int]:
    """Call the ASGI app directly. Returns status, JSON body and how many chunks the server took."""
    taken = 0
    sent: list[Any] = []

    async def receive() -> dict[str, Any]:
        nonlocal taken
        assert taken < len(chunks), "the server read past the end of the body"
        taken += 1
        return {"type": "http.request", "body": chunks[taken - 1], "more_body": taken < len(chunks)}

    async def send(message: Any) -> None:
        sent.append(message)

    path = f"{API}/requests/submit"
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
        "path": path, "raw_path": path.encode(), "root_path": "", "query_string": b"", "client": None, "server": None,
        "headers": [(k.lower().encode(), v.encode()) for k, v in {"Host": "127.0.0.1:8001", **headers}.items()],
    }  # fmt: skip
    asyncio.run(create_app(t.center, proof_path)(scope, receive, send))
    content = b"".join(m.get("body", b"") for m in sent)
    return sent[0]["status"], json.loads(content) if content.startswith(b"{") else {}, taken


PREFLIGHT = {"Origin": ALLOWED_ORIGINS[0], "Access-Control-Request-Method": "POST"}
LIMITED = [
    pytest.param("POST", {**JSON_TYPE, "Origin": ALLOWED_ORIGINS[0]}, id="post"),
    pytest.param("OPTIONS", PREFLIGHT, id="preflight"),
    pytest.param("OPTIONS", {**PREFLIGHT, "Origin": "https://evil.example"}, id="foreign-preflight"),
    pytest.param("OPTIONS", {}, id="options"),
]


@pytest.mark.parametrize(("method", "headers"), LIMITED)
def test_a_body_that_declares_too_much_is_refused_unread(
    t: Lab, proof_path: Path, method: str, headers: dict[str, str]
) -> None:
    headers = {**headers, "Content-Length": str(MAX_BODY_BYTES + 1)}
    status, body, taken = _raw(t, proof_path, method, headers, [b" " * (MAX_BODY_BYTES + 1)])
    assert (status, body["synthetic"], body["error"]["code"], taken) == (413, True, "payload_too_large", 0)


@pytest.mark.parametrize("declared", [{"Transfer-Encoding": "chunked"}, {"Content-Length": "2"}])
@pytest.mark.parametrize(("method", "headers"), LIMITED)
def test_a_streamed_body_is_cut_off_at_the_limit(
    t: Lab, proof_path: Path, method: str, headers: dict[str, str], declared: dict[str, str]
) -> None:
    status, body, taken = _raw(t, proof_path, method, {**headers, **declared}, [b" " * 1024] * 1000)
    assert (status, body["error"]["code"]) == (413, "payload_too_large")
    assert taken == MAX_BODY_BYTES // 1024 + 1


def test_a_body_of_exactly_the_limit_is_accepted(t: Lab, proof_path: Path, client: TestClient) -> None:
    assert MAX_BODY_BYTES == 4096
    content = json.dumps(_order()).encode().ljust(MAX_BODY_BYTES)
    assert client.post(f"{API}/requests/submit", content=content, headers=JSON_TYPE).status_code == 200
    assert _raw(t, proof_path, "OPTIONS", PREFLIGHT, [b" " * (MAX_BODY_BYTES // 2)] * 2)[0] == 200


def test_an_untrusted_origin_is_refused_before_its_body_is_read(t: Lab, proof_path: Path) -> None:
    headers = {**JSON_TYPE, "Transfer-Encoding": "chunked", "Origin": "https://evil.example"}
    status, body, taken = _raw(t, proof_path, "POST", headers, [b" " * 1024] * 1000)
    assert (status, body["error"]["code"], taken) == (400, "origin_not_allowed", 0)


# --------------------------------------------------------------- control proof


def _assert_no_proof(client: TestClient, code: str) -> None:
    _assert_error(client.get(f"{API}/control-proof"), 503, code)
    assert _get(client, "/health")["proof_available"] is False


def test_the_proof_is_served_as_written(client: TestClient, real_proof: bytes) -> None:
    body = _get(client, "/control-proof")
    assert body == json.loads(real_proof)
    assert body["proven"] is True and len(body["probes"]) == 14


def test_the_expected_checks_are_those_the_probes_make(real_proof: bytes) -> None:
    made = {row["probe"]: tuple(c["check"] for c in row["checks"]) for row in json.loads(real_proof)["probes"]}
    assert made == EXPECTED_CHECKS
    assert list(made) == [probe.__name__ for probe in proofs.PROBES]
    assert all(len(set(checks)) == len(checks) for checks in made.values())


def test_a_failed_check_is_served_as_failed(client: TestClient, proof_path: Path) -> None:
    proof = json.loads(proof_path.read_bytes())
    proof["probes"][3]["checks"][0]["ok"] = proof["probes"][3]["proven"] = proof["proven"] = False
    proof_path.write_text(json.dumps(proof))
    assert _get(client, "/control-proof") == proof


def _drop(proof: dict[str, Any]) -> None:
    proof["probes"].pop()


def _rename(proof: dict[str, Any]) -> None:
    proof["probes"][3]["probe"] = "something_else"


def _repeat(proof: dict[str, Any]) -> None:
    proof["probes"][3] = proof["probes"][4]


def _add(proof: dict[str, Any]) -> None:
    proof["probes"].append({**proof["probes"][0], "probe": "extra"})


def _drop_check(proof: dict[str, Any]) -> None:
    proof["probes"][3]["checks"].pop()


def _rename_check(proof: dict[str, Any]) -> None:
    proof["probes"][3]["checks"][0]["check"] = "any other text"


def _repeat_check(proof: dict[str, Any]) -> None:
    proof["probes"][3]["checks"].append(proof["probes"][3]["checks"][0])


def _add_check(proof: dict[str, Any]) -> None:
    proof["probes"][3]["checks"].append({"check": "any other text", "ok": True})


def _swap_checks(proof: dict[str, Any]) -> None:
    one, other = proof["probes"][3:5]
    one["checks"], other["checks"] = other["checks"], one["checks"]


@pytest.mark.parametrize(
    "damage",
    [
        _drop,
        _rename,
        _repeat,
        _add,
        _drop_check,
        _rename_check,
        _repeat_check,
        _add_check,
        _swap_checks,
        lambda p: p.update(probes=[]),
        lambda p: p.update(policy_version="ironcrest-policy-v0"),
        lambda p: p.update(policy_fingerprint="0" * 64),
        lambda p: p.update(synthetic=False),
        lambda p: p.update(extra="field"),
        lambda p: p.pop("git_dirty"),
        lambda p: p.update(proven=False),
    ],
)
def test_a_stale_incomplete_or_malformed_proof_is_invalid(
    client: TestClient, proof_path: Path, damage: Callable[[dict[str, Any]], Any]
) -> None:
    proof = json.loads(proof_path.read_bytes())
    damage(proof)
    proof_path.write_text(json.dumps(proof))
    _assert_no_proof(client, "proof_invalid")


@pytest.mark.parametrize("content", [b"", b"{", b"[]", b"\xff\xfe"])
def test_a_proof_that_is_not_json_is_invalid(client: TestClient, proof_path: Path, content: bytes) -> None:
    proof_path.write_bytes(content)
    _assert_no_proof(client, "proof_invalid")


@pytest.mark.parametrize(
    "change", [{"policy_version": "other"}, {"rules": (*IRONCREST_RULES, PolicyRule("extra", "permit", "extra"))}]
)
def test_a_proof_is_invalid_once_the_server_enforces_another_policy(
    t: Lab, proof_path: Path, change: dict[str, Any]
) -> None:
    t.restart(**change)
    _assert_no_proof(_client(t, proof_path), "proof_invalid")


def test_a_missing_proof_is_unavailable_until_it_is_generated(t: Lab, tmp_path: Path, real_proof: bytes) -> None:
    path = tmp_path / "later" / "c1-control-proof" / "control_proof.json"
    client = _client(t, path)
    _assert_no_proof(client, "proof_unavailable")
    path.mkdir(parents=True)  # a directory in its place
    _assert_no_proof(client, "proof_unavailable")
    path.rmdir()
    path.write_bytes(real_proof)
    assert _get(client, "/health")["proof_available"] is True


def _link_dir(link: Path, target: Path) -> None:
    if sys.platform == "win32":  # a junction needs no privilege, unlike a symlink
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.parametrize("inside", [True, False], ids=["inside", "outside"])
def test_a_linked_proof_directory_is_refused(
    client: TestClient, proof_path: Path, tmp_path: Path, inside: bool
) -> None:
    target = (proof_path.parent.parent if inside else tmp_path) / "moved"
    proof_path.parent.rename(target)
    _link_dir(proof_path.parent, target)
    assert proof_path.is_file()
    _assert_no_proof(client, "proof_unavailable")


@pytest.mark.parametrize("inside", [True, False], ids=["inside", "outside"])
def test_a_linked_proof_file_is_refused(client: TestClient, proof_path: Path, tmp_path: Path, inside: bool) -> None:
    target = (proof_path.parent if inside else tmp_path) / "real.json"
    proof_path.rename(target)
    try:
        proof_path.symlink_to(target)
    except OSError:
        pytest.skip("this Windows account may not create symlinks")
    assert proof_path.is_file()
    _assert_no_proof(client, "proof_unavailable")


def test_a_path_reported_as_a_symlink_is_refused(
    client: TestClient, proof_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same check without creating a link, which Windows may not allow."""
    real = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda p: p.name == proof_path.name or real(p))
    _assert_no_proof(client, "proof_unavailable")


@pytest.mark.skipif(os.open not in os.supports_dir_fd, reason="needs O_NOFOLLOW and dir_fd")
@pytest.mark.parametrize("link", ["file", "directory"])
def test_a_link_made_after_the_check_is_not_followed(
    client: TestClient, proof_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link: str
) -> None:
    victim = proof_path if link == "file" else proof_path.parent
    target = tmp_path / "target"
    victim.rename(target)
    victim.symlink_to(target)
    monkeypatch.setattr(proof_module, "_refuse_link", lambda _: None)
    _assert_no_proof(client, "proof_unavailable")


# ------------------------------------------------------- server and enrollment


def _enrolled(state: Path) -> set[str]:
    center = ControlCenter(state)
    try:
        return {row["operator_id"] for row in center.store.overview()["operators"]}
    finally:
        center.close()


def _shown(text: str) -> dict[str, SecretStr]:
    rows = [line.split() for line in text.splitlines() if "icop_" in line]
    return {operator_id: SecretStr(credential) for operator_id, credential in rows}


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, dict[str, Any]]]:
    calls: list[tuple[Any, dict[str, Any]]] = []
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **kwargs: calls.append((app, kwargs)))
    return calls


def test_a_new_state_is_seeded_once_and_its_credentials_work(
    tmp_path: Path, served: list[Any], capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    server.main(["--state-dir", str(state)])
    captured = capsys.readouterr()
    shown = _shown(captured.err)
    assert "icop_" not in captured.out
    assert set(shown) == {o.operator_id for o in DEFAULT_OPERATORS} == _enrolled(state)
    assert served[0][1] == {"host": "127.0.0.1", "port": 8001, "access_log": False}

    server.main(["--state-dir", str(state), "--host", "lab.internal", "--port", "9000"])
    again = capsys.readouterr()
    assert "icop_" not in again.err + again.out
    assert served[1][1] == {"host": "lab.internal", "port": 9000, "access_log": False}

    center = ControlCenter(state)
    try:
        assert center.store.overview()["executions"] == {"dead_letter": 1, "succeeded": 1, "unknown": 1}
        center.set_kill_switch(COMPLIANCE, shown[COMPLIANCE], "global", engaged=True, reason="It works")
    finally:
        center.close()


def test_the_running_server_does_not_log_urls(tmp_path: Path) -> None:
    code = "import sys; from control_center_api.server import main; main(sys.argv[1:])"
    args = ["--port", "0", "--no-seed-demo", "--state-dir", str(tmp_path / "state")]
    process = subprocess.Popen(
        [sys.executable, "-c", code, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    watchdog = threading.Timer(60, process.kill)
    watchdog.start()
    try:
        assert process.stdout is not None
        log = ""
        while "running on http://" not in log:
            line = process.stdout.readline()
            assert line, log
            log += line
        base = log.rpartition("running on ")[2].split()[0]
        with httpx.Client(base_url=base, trust_env=False) as http:
            assert http.get(f"{API}/health?credential=icop_in_query").status_code == 200
            assert http.get(f"{API}/icop_in_path").status_code == 404
            assert http.get(f"{API}/health?x=icop_refused", headers={"Host": "evil.example"}).status_code == 400
    finally:
        process.kill()
        log += process.communicate()[0]
        watchdog.cancel()
    assert not [name for name in ("icop_in_query", "icop_in_path", "icop_refused", "/health") if name in log]


def test_defaults_are_inside_the_ignored_artifacts_directory() -> None:
    artifacts = REPO_ROOT / "artifacts"
    assert server.DEFAULT_STATE_DIR == artifacts / "c2-control-state"
    assert server.DEFAULT_PROOF_PATH == artifacts / "c1-control-proof" / "control_proof.json"


class _PipeThatCloses:
    """Accepts the heading and breaks at the first credential."""

    def write(self, text: str) -> int:
        if "icop_" in text:
            raise BrokenPipeError
        return len(text)

    def flush(self) -> None:
        pass


def test_credentials_that_could_not_be_shown_enroll_nobody(
    tmp_path: Path, served: list[Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    with monkeypatch.context() as mp:
        mp.setattr(sys, "stderr", _PipeThatCloses())
        with pytest.raises(BrokenPipeError):
            server.main(["--state-dir", str(state)])
    assert served == [] and _enrolled(state) == set()
    server.main(["--state-dir", str(state)])  # the same directory can simply be used again
    assert set(_shown(capsys.readouterr().err)) == _enrolled(state) and len(served) == 1


KILLED = """
import os, sys
from control_center.engine import ControlCenter
center = ControlCenter(sys.argv[1])
def show(issued):
    print(len(issued), flush=True)
    os._exit(9)
center.enroll_operators(iterations=1000, show=show)
"""


def test_a_process_killed_while_it_shows_credentials_enrolls_nobody(tmp_path: Path) -> None:
    done = subprocess.run([sys.executable, "-c", KILLED, str(tmp_path / "state")], capture_output=True, text=True)
    assert (done.returncode, done.stdout.strip()) == (9, "3"), done.stderr
    assert _enrolled(tmp_path / "state") == set()


def test_a_partly_enrolled_state_is_refused_with_a_way_out(
    tmp_path: Path, served: list[Any], capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    center = ControlCenter(state)
    center.enroll_operators(DEFAULT_OPERATORS[:1], FAST)
    center.close()
    with pytest.raises(SystemExit) as stopped:
        server.main(["--state-dir", str(state)])
    message = str(stopped.value.code)
    for operator in DEFAULT_OPERATORS[1:]:
        assert operator.operator_id in message
    assert DEFAULT_OPERATORS[0].operator_id not in message and "another --state-dir" in message
    assert served == [] and "icop_" not in capsys.readouterr().err
    assert _enrolled(state) == {DEFAULT_OPERATORS[0].operator_id}


# --------------------------------------------------------------------- leakage


def test_no_response_holds_a_secret(client: TestClient, t: Lab) -> None:
    seed_demo(t.center)
    url = f"{API}/approvals/{_pending(client)}/approve"
    _ok(client.post(url, json=REASON, headers=_auth(t)))
    pages = [client.get(API + path, params={"limit": 200} if path in GETS[2:5] else {}).text for path in GETS]
    for secret in (*_secrets(t), "icop_", str(t.directory), "credential_hash"):
        assert all(secret not in page for page in pages)


@pytest.mark.parametrize(
    ("error", "code"),
    [(sqlite3.OperationalError("secret at C:/x.sqlite"), "storage_unavailable"), (RuntimeError("secret"), "internal_error")],
)
def test_unexpected_failures_tell_and_log_nothing(
    t: Lab, client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, error: Exception, code: str
) -> None:
    def broken(*_: Any, **__: Any) -> None:
        raise error

    for target, name in ((t.center.store, "overview"), (t.center, "submit"), (t.center, "approve")):
        monkeypatch.setattr(target, name, broken)
    origin = {"Origin": ALLOWED_ORIGINS[0]}
    with caplog.at_level(logging.DEBUG):
        for response in (
            client.get(f"{API}/overview", headers=origin),
            client.post(f"{API}/requests/submit", json=_order(), headers=origin),
            client.post(f"{API}/approvals/{NO_APPROVAL}/approve", json=REASON, headers=_auth(t) | origin),
        ):
            _assert_error(response, response.status_code, code)
            assert response.status_code >= 500 and "secret" not in response.text
            assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGINS[0]
    for leak in ("secret", "Traceback", "icop_"):
        assert leak not in caplog.text


def test_an_unlisted_refusal_is_still_a_refusal(client: TestClient, t: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*_: Any) -> None:
        raise ControlRefused("custom_rule_reason")

    monkeypatch.setattr(t.center, "submit", refused)
    assert client.post(f"{API}/requests/submit", json=_order()).status_code == 403


# ----------------------------------------------------------------- concurrency


def _at_once(count: int, call: Callable[[int], Response]) -> list[Response]:
    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(call, range(count)))


def test_concurrent_executions_of_one_approval_write_once(client: TestClient, t: Lab) -> None:
    approval_id = _pending(client)
    t.approve(approval_id)
    with client:  # one event loop for every thread, as in the server
        responses = _at_once(12, lambda _: client.post(f"{API}/approvals/{approval_id}/execute", json=_order()))
    assert sorted(r.status_code for r in responses) == [200] + [409] * 11
    assert {r.json()["error"]["code"] for r in responses if r.status_code == 409} == {"approval_consumed"}
    assert len(t.center.backoffice) == 1


def test_concurrent_decisions_have_one_winner(client: TestClient, t: Lab) -> None:
    url = f"{API}/approvals/{_pending(client)}"
    actions = ("approve", "deny")
    with client:
        responses = _at_once(8, lambda n: client.post(f"{url}/{actions[n % 2]}", json=REASON, headers=_auth(t)))
    assert sorted(r.status_code for r in responses) == [200] + [409] * 7
    (winner,) = [r.json()["approval"]["status"] for r in responses if r.status_code == 200]
    assert _get(client, "/approvals")["items"][0]["status"] == winner


def test_reads_during_writes_see_consistent_state(client: TestClient, t: Lab) -> None:
    for scope in ("global", "downtown"):
        t.center.set_budget_cap(COMPLIANCE, t.credentials[COMPLIANCE], scope, 100, "Room for the test")

    def call(n: int) -> Response:
        if n % 2:
            return client.post(f"{API}/requests/submit", json=_order(f"wo-many-{n:04d}", "P3"))
        return client.get(API + GETS[1 + (n // 2) % 4])

    with client, ThreadPoolExecutor(8) as pool:
        responses = list(pool.map(call, range(64)))
    for n, response in enumerate(responses):
        body = _ok(response)
        if "budgets" in body:
            spent = {row["scope"]: row["spent_micro_usd"] for row in body["budgets"]}
            # The spend is reserved in the transaction that admits the execution.
            admitted = sum(n for name, n in body["counts"].items() if name.startswith("executions_"))
            assert spent["global"] == spent["downtown"] == 250_000 * admitted
        elif n % 2:
            assert body["outcome"]["status"] == "executed"
    assert len(t.center.backoffice) == _get(client, "/executions")["total"] == 32
