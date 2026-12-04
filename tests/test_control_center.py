"""Agent Control Center: identity, durable state, approvals, limits, and crash recovery."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from pydantic import SecretStr

from contracts.models import Principal
from control_center import backoffice, cli, engine, proofs
from control_center.backoffice import BackOffice, WriteFenced
from control_center.engine import APPROVAL_TTL_MS, RECONCILE_GRACE_MS, ControlCenter, ControlRequest
from control_center.identity import ControlRefused, clean_text, hash_credential, new_credential, verify_credential
from control_center.proofs import COMPLIANCE, GM, GM_WEST, STAFF, ProcessDied, lab, work_order
from control_center.store import ControlStore, ControlTx
from policy_guard import IRONCREST_RULES, POLICY_VERSION, PolicyGateway, PolicyRule, SimClock, TransientError

FAST = 1_000  # PBKDF2 rounds; the default is slow on purpose
MANAGER = Principal(role="club_manager", club_id="downtown")
CORPORATE = Principal(role="corporate_compliance", club_id="downtown")


@pytest.fixture
def t():
    with lab(FAST) as made:
        yield made


def ask(tool, arguments, caller=STAFF, key=None, agent="agent:triage-bot"):
    return ControlRequest(agent, caller, tool, arguments, key)


def escalation(incident="INC-1002", caller=STAFF, key="esc-test-0001", reason="Needs a manager"):
    return ask("escalate_incident", {"incident_id": incident, "reason": reason}, caller, key)


def export(key="exp-test-0001", caller=CORPORATE):
    return ask("export_vendor_rate_card", {"vendor": "Synthetic Treadmills"}, caller, key)


def code_of(action):
    with pytest.raises(ControlRefused) as caught:
        action()
    return caught.value.code


def reasons(t):
    return [e.reason_code for e in t.center.store.audit_entries()]


# --------------------------------------------------------------------------- probes and CLI


@pytest.mark.parametrize("probe", proofs.PROBES, ids=lambda p: p.__name__)
def test_probe_proves_its_control(probe):
    row = proofs.run_probe(probe, FAST)
    assert row["proven"], [c for c in row["checks"] if not c["ok"]]


def test_there_are_fourteen_probes():
    assert len({probe.__name__ for probe in proofs.PROBES}) == 14


def _skip(*_args, **_kwargs):
    return None


_revoke = BackOffice.revoke


@pytest.mark.parametrize(
    ("probe", "target", "name", "broken"),
    [
        (proofs.agent_self_approval, engine, "verify_credential", lambda *_: True),
        (proofs.wrong_club_operator_approval, engine, "may_govern_request", lambda *_: True),
        (proofs.tampered_args_replay, engine, "_fingerprint", lambda row: "same"),
        (proofs.kill_switch_after_approval, ControlTx, "require_running", _skip),
        (proofs.budget_exceeded_after_approval, ControlTx, "require_budget", _skip),
        (proofs.crash_after_write_no_duplicate, engine, "_execution_for", None),
        (proofs.policy_rules_drift_same_version, PolicyGateway, "policy_fingerprint", "0" * 64),
        # Looks the record up but revokes no attempt.
        (proofs.stalled_writer_cannot_duplicate, BackOffice, "revoke", lambda s, ref, _: _revoke(s, ref, 0)),
    ],
)
def test_probe_fails_when_its_control_is_broken(monkeypatch, probe, target, name, broken):
    if broken is None:  # pretend that every unknown write was dead-lettered, so replays are blind
        original = engine._execution_for
        broken = lambda tx, who, i: {**original(tx, who, i), "status": "dead_letter"}  # noqa: E731
    monkeypatch.setattr(target, name, broken)
    assert not proofs.run_probe(probe, FAST)["proven"]


def test_a_probe_that_checks_nothing_or_stops_early_is_not_proven():
    def empty(_t):
        pass

    def broken(t):
        t.check("fine", True)
        raise RuntimeError

    assert not proofs.run_probe(empty, FAST)["proven"]
    assert not proofs.run_probe(broken, FAST)["proven"]


def test_cli_demo(capsys):
    assert cli.main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "100% SYNTHETIC DATA" in out and "icop_" not in out


def test_cli_prove_controls_writes_the_proof_and_fails_if_one_control_fails(monkeypatch, tmp_path, capsys):
    rows = [{"probe": "a", "proven": True, "checks": [{"check": "x", "ok": True}]}]
    monkeypatch.setattr(cli, "run_probes", lambda: rows)
    assert cli.main(["prove-controls", "--output-dir", str(tmp_path)]) == 0
    raw = (tmp_path / "control_proof.json").read_bytes()
    proof = json.loads(raw)
    assert b"\r" not in raw and proof["proven"] is True
    assert proof["policy_version"] == POLICY_VERSION
    assert proof["policy_fingerprint"] == PolicyGateway().policy_fingerprint
    rows.append({"probe": "b", "proven": False, "checks": [{"check": "y", "ok": False}]})
    assert cli.main(["prove-controls", "--output-dir", str(tmp_path)]) == 1
    assert "NOT PROVEN b" in capsys.readouterr().out


# --------------------------------------------------------------------------- identity


def test_credentials_are_random_salted_and_verified():
    credential = new_credential()
    stored = hash_credential(credential, FAST)
    assert verify_credential(credential, stored)
    assert not verify_credential(new_credential(), stored)
    assert not verify_credential(credential, None)
    assert hash_credential(credential, FAST).digest != stored.digest
    assert credential.get_secret_value() not in repr(credential) + repr(stored)


def test_no_agent_can_be_enrolled_as_an_operator(t):
    template = engine.DEFAULT_OPERATORS[0]
    for changes in ({"operator_id": "agent:triage-bot"}, {"operator_id": "operator:x", "role": "club_staff"}):
        with pytest.raises(sqlite3.IntegrityError):
            t.center.enroll_operators((replace(template, **changes),), FAST)
    assert code_of(lambda: t.center.enroll_operators(iterations=FAST)) == "operator_already_enrolled"


def test_agents_are_refused_on_every_operator_action(t):
    approval_id = str(t.center.submit(work_order()).approval_id)
    for actor, credential in (
        ("agent:triage-bot", t.credentials[COMPLIANCE]),
        ("operator:nobody", t.credentials[COMPLIANCE]),
        (COMPLIANCE, SecretStr("")),
    ):
        for action in (
            lambda: t.center.approve(actor, credential, approval_id, "ok"),
            lambda: t.center.deny(actor, credential, approval_id, "ok"),
            lambda: t.center.set_kill_switch(actor, credential, "global", engaged=False, reason="ok"),
            lambda: t.center.set_budget_cap(actor, credential, "global", 900, "ok"),
            lambda: t.center.replay_dead_letter(actor, credential, "exe_x", "ok"),
            lambda: t.center.reconcile_pending_write(actor, credential, "exe_x", "ok"),
        ):
            assert code_of(action) == "operator_authentication_failed"
    assert t.center.store.approval(approval_id)["status"] == "pending"


@pytest.mark.parametrize("agent", ["operator:gm-downtown", "agent:unregistered", "agent:", "agent:triage-bot\n"])
def test_only_registered_agents_may_submit(t, agent):
    assert t.center.submit(replace(work_order(), agent_id=agent)).reason_code == "unknown_agent"


def test_operator_authority_is_scoped(t):
    c, creds = t.center, t.credentials
    westside = ask(
        "create_work_order",
        {
            "club_id": "westside",
            "asset_id": "WS-TREADMILL-01",
            "priority": "P3",
            "summary": "x",
            "idempotency_key": "ws-test-0001",
        },
        CORPORATE,
    )
    cross = str(c.submit(westside).approval_id)
    rate_card = str(c.submit(export()).approval_id)
    assert code_of(lambda: t.approve(cross, GM)) == "operator_not_authorized"
    assert code_of(lambda: t.approve(rate_card, GM)) == "operator_not_authorized"
    t.approve(cross, GM_WEST)
    t.approve(rate_card, COMPLIANCE)
    assert c.execute_approved(rate_card, export()).status == "executed"

    def stop(who, scope, engaged=True):
        c.set_kill_switch(who, creds[who], scope, engaged=engaged, reason="Test")

    assert code_of(lambda: stop(GM, "global")) == "operator_not_authorized"
    assert code_of(lambda: stop(GM, "westside")) == "operator_not_authorized"
    assert code_of(lambda: stop(COMPLIANCE, "nowhere")) == "invalid_scope"
    assert code_of(lambda: c.set_budget_cap(GM, creds[GM], "downtown", 1, "x")) == "operator_not_authorized"
    stop(GM, "downtown")
    stop(GM, "downtown", engaged=False)
    stop(COMPLIANCE, "downtown")
    for engaged in (False, True):  # neither release it nor take it over
        assert code_of(lambda e=engaged: stop(GM, "downtown", e)) == "operator_not_authorized"


def test_cross_club_and_missing_records_look_the_same(t):
    for make in (
        lambda incident: ask("get_incident", {"incident_id": incident}),
        lambda incident: escalation(incident),
        lambda incident: escalation(incident, MANAGER),
    ):
        other_club, missing = t.center.submit(make("INC-1008")), t.center.submit(make("INC-9999"))
        assert other_club.reason_code == missing.reason_code == "resource_out_of_scope"
        assert other_club.result is None and missing.result is None
    # The club a caller names does not matter, only the one that owns the asset.
    assert t.center.submit(work_order(asset_id="WS-TREADMILL-01")).reason_code == "resource_out_of_scope"


# --------------------------------------------------------------------------- storage


def test_no_plaintext_credentials_or_personal_data_are_stored(t):
    email, phone, secret = "pat.example@mail.example", "555-867-5309", "hunter2-hunter2"
    credential = t.credentials[GM].get_secret_value()
    text = f"Call {phone} or {email}, password: {secret}, {credential}"
    request = work_order(summary=text)
    approval_id = str(t.center.submit(request).approval_id)
    t.center.approve(GM, t.credentials[GM], approval_id, text)
    assert t.center.execute_approved(approval_id, request).status == "executed"
    t.center.submit(ask("search_sops", {"query": text}))
    t.center.submit(ask("send_external_email", {"to": email, "body": text}))
    t.center.submit(ask(text, {text: text}, agent=text))
    t.center.submit(replace(escalation(), idempotency_key=credential[:60]))
    t.center.submit(replace(escalation(), idempotency_key="2125551234"))
    t.center.execute_approved(credential, request)
    for wrong in (credential, email):
        code_of(lambda w=wrong: t.center.approve(w, t.credentials[GM], w, "ok"))
        code_of(lambda w=wrong: t.center.set_kill_switch(GM, t.credentials[GM], w, engaged=True, reason="ok"))
        code_of(lambda: t.center.approve(GM, SecretStr("icop_wrong"), approval_id, "ok"))
    t.center.close()
    files = list(t.directory.iterdir())
    assert len(files) >= 3
    for path in files:
        blob = path.read_bytes()
        for raw in (email, phone, secret, credential, credential[:40], "2125551234"):
            assert raw.encode() not in blob, path.name


def test_clean_text_leaves_ordinary_text_alone():
    ordinary = "Token machine by the secret garden sauna needs a password reset; bearer is out"
    assert clean_text(ordinary) == ordinary
    assert clean_text(clean_text("api key = abc123")) == "[REDACTED_SECRET]"


def test_audit_log_is_append_only(t):
    db = sqlite3.connect(t.directory / "control.sqlite")
    before = db.execute("SELECT * FROM audit_log").fetchall()
    first = before[0]
    marks = ", ".join("?" * len(first))
    for statement, params in (
        ("UPDATE audit_log SET outcome = 'x'", ()),
        ("UPDATE OR REPLACE audit_log SET seq = 2 WHERE seq = 1", ()),
        ("DELETE FROM audit_log", ()),
        ("DELETE FROM audit_log WHERE seq = 1", ()),
        (f"INSERT OR REPLACE INTO audit_log VALUES ({marks})", (*first[:2], "forged", *first[3:])),
    ):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute(statement, params)
    assert db.execute("SELECT * FROM audit_log").fetchall() == before
    db.close()


def test_approval_binding_and_final_status_cannot_be_edited(t):
    request = work_order()
    approval_id = t.approved(request)
    t.center.execute_approved(approval_id, request)
    db = sqlite3.connect(t.directory / "control.sqlite")
    for change in ("expires_at_ms = expires_at_ms + 1", "target_club_id = 'harbor'", "status = 'approved'"):
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(f"UPDATE approvals SET {change}")
    db.close()


@pytest.mark.parametrize(
    "damage",
    ["PRAGMA user_version = 1", "PRAGMA user_version = 3", "PRAGMA user_version = 0", "DROP TRIGGER audit_log_no_delete", "DROP TABLE spend"],
)
def test_store_with_another_schema_is_refused(tmp_path, damage):
    path = tmp_path / "control.sqlite"
    ControlStore(path, SimClock(1.0)).close()
    db = sqlite3.connect(path)
    db.execute(damage)
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="incompatible control store"):
        ControlStore(path, SimClock(1.0))


@pytest.mark.parametrize("damage", ["PRAGMA user_version = 9", "DROP TABLE fences", "DROP TABLE records"])
def test_back_office_with_another_schema_is_refused(tmp_path, damage):
    path = tmp_path / "backoffice.sqlite"
    BackOffice(path).close()
    db = sqlite3.connect(path)
    db.execute(damage)
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="incompatible back office"):
        BackOffice(path)


def test_back_office_without_the_unique_key_is_refused(tmp_path):
    db = sqlite3.connect(tmp_path / "backoffice.sqlite")
    for statement in backoffice._SCHEMA:
        db.execute(statement.replace(" UNIQUE", ""))
    db.execute(f"PRAGMA user_version = {backoffice.SCHEMA_VERSION}")
    db.commit()
    db.close()
    with pytest.raises(ValueError, match="incompatible back office"):
        BackOffice(tmp_path / "backoffice.sqlite")


def test_foreign_keys_are_enforced(t):
    with pytest.raises(sqlite3.IntegrityError), t.center.store.transaction() as tx:
        tx.db.execute("UPDATE kill_switches SET changed_by = 'operator:ghost'")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_files_are_private(t):
    for path in t.directory.iterdir():
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


# --------------------------------------------------------------------------- approvals


def test_concurrent_executions_consume_an_approval_once(t):
    request = work_order()
    approval_id = t.approved(request)
    # A second control center on the same files stands in for a second process.
    other = ControlCenter(t.directory, clock=t.clock)
    barrier = threading.Barrier(8)

    def run(number):
        barrier.wait()
        return (t.center, other)[number % 2].execute_approved(approval_id, request)

    try:
        with ThreadPoolExecutor(8) as pool:
            outcomes = list(pool.map(run, range(8)))
    finally:
        other.close()
    assert sorted(o.status for o in outcomes) == ["executed"] + ["refused"] * 7
    assert {o.reason_code for o in outcomes if o.status == "refused"} == {"approval_consumed"}
    assert len(t.center.backoffice) == 1


def test_concurrent_permitted_submissions_write_once(t):
    request = work_order(priority="P3")
    barrier = threading.Barrier(6)

    def run(_):
        barrier.wait()
        return t.center.submit(request).status

    with ThreadPoolExecutor(6) as pool:
        statuses = list(pool.map(run, range(6)))
    assert statuses.count("executed") == 1
    assert set(statuses) <= {"executed", "deduplicated", "write_status_unknown"}
    assert len(t.center.backoffice) == 1 and t.center.store.spent("global") == 250_000


def test_repeated_submission_reuses_the_open_approval(t):
    first, second = t.center.submit(work_order()), t.center.submit(work_order())
    assert first.approval_id == second.approval_id
    assert t.center.submit(work_order(summary="Something else")).reason_code == "idempotency_conflict"


def test_denied_and_undecided_approvals_do_not_run(t):
    request = work_order()
    approval_id = str(t.center.submit(request).approval_id)
    assert t.center.execute_approved(approval_id, request).reason_code == "approval_pending"
    t.center.deny(GM, t.credentials[GM], approval_id, "Not needed")
    assert t.center.execute_approved(approval_id, request).reason_code == "approval_denied"
    assert code_of(lambda: t.approve(approval_id)) == "approval_denied"
    assert t.center.execute_approved("apr_" + "0" * 32, request).reason_code == "approval_not_found"
    assert len(t.center.backoffice) == 0


def test_expired_request_cannot_be_approved_but_can_be_asked_again(t):
    old = str(t.center.submit(work_order()).approval_id)
    t.clock.advance(APPROVAL_TTL_MS)
    assert code_of(lambda: t.approve(old)) == "approval_expired"
    assert t.center.store.approval(old)["status"] == "expired"
    assert t.center.submit(work_order()).approval_id != old


def test_a_rule_change_is_applied_before_an_approved_request_runs(t):
    request = work_order()
    approval_id = t.approved(request)
    t.center.gateway = PolicyGateway((*t.center.gateway.rules, PolicyRule("stop", "forbid", "work_orders_paused")))
    assert t.center.execute_approved(approval_id, request).reason_code == "work_orders_paused"


def drifted(*extra):
    """The shipped version name on changed rules. They still decide these requests the same way."""
    unrelated = PolicyRule("permit-new-tool", "permit", "new_tool", actions=("new_tool",))
    return PolicyGateway((*IRONCREST_RULES, unrelated, *extra), POLICY_VERSION)


def test_changed_rules_under_the_same_version_refuse_open_approvals(t):
    approved, waiting = work_order(), work_order("wo-proof-0002")
    approval_id = t.approved(approved)
    waiting_id = str(t.center.submit(waiting).approval_id)
    shipped = t.center.gateway
    assert t.center.store.approval(approval_id)["policy_fingerprint"] == shipped.policy_fingerprint
    t.center.gateway = drifted()
    code = "policy_fingerprint_mismatch"
    assert t.center.execute_approved(approval_id, approved).reason_code == code
    assert t.center.submit(waiting).reason_code == code
    assert code_of(lambda: t.approve(waiting_id)) == code
    assert t.center.store.approval(approval_id)["status"] == "approved"  # refused, not consumed
    assert len(t.center.backoffice) == 0 and t.center.store.spent("global") == 0
    t.center.deny(GM, t.credentials[GM], waiting_id, "The rules changed")  # denying is always possible
    fresh = work_order("wo-proof-0003")
    assert t.center.execute_approved(t.approved(fresh), fresh).status == "executed"
    t.center.gateway = shipped
    assert t.center.execute_approved(approval_id, approved).status == "executed"


@pytest.mark.parametrize("approved", [False, True], ids=["pending", "approved"])
def test_submit_does_not_reuse_an_approval_that_expires_during_the_request(t, monkeypatch, approved):
    """The deadline passes after the expiry sweep and before the admission transaction starts."""
    request = work_order()
    first = t.approved(request) if approved else t.center.submit(request).approval_id
    prepare, wait_ms = t.center._prepare, [APPROVAL_TTL_MS - 1, 1, 0]

    def prepare_slowly(request_):
        prepared = prepare(request_)
        t.clock.advance(wait_ms.pop(0))
        return prepared

    monkeypatch.setattr(t.center, "_prepare", prepare_slowly)
    assert t.center.submit(request).approval_id == first  # 1 ms before the deadline
    late = t.center.submit(request)
    assert (late.status, late.reason_code, late.approval_id) == ("refused", "approval_expired", None)
    fresh = t.center.submit(request)
    assert fresh.status == "pending_approval" and fresh.approval_id != first
    assert t.center.store.approval(first)["status"] == "expired" and len(t.center.backoffice) == 0


def test_the_fingerprint_is_checked_when_the_approval_is_consumed(t, monkeypatch):
    """The rules change after the request was evaluated and before the transaction starts."""
    request = work_order()
    approval_id = t.approved(request)
    prepare = t.center._prepare

    def prepare_then_change(request_):
        prepared = prepare(request_)
        t.center.gateway = drifted()
        return prepared

    monkeypatch.setattr(t.center, "_prepare", prepare_then_change)
    assert t.center.execute_approved(approval_id, request).reason_code == "policy_fingerprint_mismatch"
    assert t.center.store.approval(approval_id)["status"] == "approved" and len(t.center.backoffice) == 0


def test_a_replay_is_refused_after_the_rules_changed_under_the_same_version(t):
    # A replay does not evaluate the rules again, so without this check a new forbid would not stop it.
    execution_id = dead_letter(t)
    act = (GM, t.credentials[GM], execution_id, "x")
    t.center.gateway = drifted(PolicyRule("stop", "forbid", "work_orders_paused"))
    assert code_of(lambda: t.center.replay_dead_letter(*act)) == "policy_fingerprint_mismatch"
    assert len(t.center.backoffice) == 0
    t.center.gateway = PolicyGateway()
    assert t.center.replay_dead_letter(*act).status == "executed"


def test_a_careless_rule_set_still_cannot_send_email(t):
    t.center.gateway = PolicyGateway((PolicyRule("all", "permit", "all"),))
    outcome = t.center.submit(ask("send_external_email", {"to": "a", "body": "b"}, CORPORATE, "email-0001"))
    assert (outcome.status, outcome.reason_code) == ("refused", "tool_not_allowed_for_role")


# --------------------------------------------------------------------------- requests


def test_reads_return_authorized_structured_data_only(t):
    incident = t.center.submit(ask("get_incident", {"incident_id": "INC-1002"}))
    assert set(incident.result.output) == {"incident_id", "club_id", "asset_id", "severity"}
    query = ask("search_sops", {"query": "vendor rate contract pricing"})
    assert "SOP-VENDOR-v1" not in t.center.submit(query).result.output["doc_ids"]
    assert "SOP-VENDOR-v1" in t.center.submit(replace(query, on_behalf_of=CORPORATE)).result.output["doc_ids"]
    assert t.center.submit(ask("get_incident", {"incident_id": "INC-1008"}, CORPORATE)).status == "executed"


@pytest.mark.parametrize(
    ("request_", "code"),
    [
        (ask("drop_tables", {}), "unknown_tool"),
        (ask("get_incident", {"incident_id": "INC-1"}), "invalid_arguments"),
        (ask("get_incident", {"incident_id": "INC-1002", "club_id": "downtown"}), "invalid_arguments"),
        (work_order(summary="5551234567 " * 25), "invalid_arguments"),  # too long once redacted
        (replace(work_order(), idempotency_key="another-key-1"), "idempotency_key_mismatch"),
        (escalation(key=None), "invalid_idempotency_key"),
        (escalation(key="short"), "invalid_idempotency_key"),
        (escalation(key="has spaces in it"), "invalid_idempotency_key"),
    ],
)
def test_invalid_requests_are_refused(t, request_, code):
    outcome = t.center.submit(request_)
    assert (outcome.status, outcome.reason_code) == ("refused", code)
    assert outcome.tool_name in (*engine.TOOL_SCHEMAS, "unknown")
    assert reasons(t)[-1] == code and len(t.center.backoffice) == 0


def test_escalations_follow_the_caller_role(t):
    paused = t.center.submit(escalation())
    assert paused.status == "pending_approval"
    t.approve(paused.approval_id)
    assert t.center.execute_approved(str(paused.approval_id), escalation()).status == "executed"
    direct = t.center.submit(escalation(caller=MANAGER, key="esc-test-0002"))
    assert direct.status == "executed" and direct.result.output["record_id"].startswith("ESC-")
    # The first caller's key does not answer a different caller.
    assert t.center.submit(escalation(caller=MANAGER)).reason_code == "idempotency_conflict"


# --------------------------------------------------------------------------- limits


def test_club_stop_covers_reads_and_both_clubs_involved(t):
    t.center.set_kill_switch(GM_WEST, t.credentials[GM_WEST], "westside", engaged=True, reason="Test")
    t.restart()
    read = ask("get_incident", {"incident_id": "INC-1008"}, CORPORATE)
    assert t.center.submit(read).reason_code == "kill_switch_club"
    from_westside = ask(
        "get_incident", {"incident_id": "INC-1002"}, Principal(role="corporate_compliance", club_id="westside")
    )
    assert t.center.submit(from_westside).reason_code == "kill_switch_club"
    assert t.center.submit(ask("get_incident", {"incident_id": "INC-1002"})).status == "executed"


@pytest.mark.parametrize("cap", [float("nan"), float("inf"), -0.01, 1000.01, 1e300, True, "5", None])
def test_invalid_budget_caps_are_refused(t, cap):
    who = (COMPLIANCE, t.credentials[COMPLIANCE])
    assert code_of(lambda: t.center.set_budget_cap(*who, "global", cap, "x")) == "invalid_budget_cap"


def test_budget_is_spent_exactly_and_then_stops(t):
    t.center.set_budget_cap(COMPLIANCE, t.credentials[COMPLIANCE], "downtown", 0.5, "x")
    for number in (1, 2):
        assert t.center.submit(work_order(f"wo-test-000{number}", "P3")).status == "executed"
    for priority in ("P3", "P1"):  # checked at intake too, before an approval is queued
        assert t.center.submit(work_order("wo-test-0003", priority)).reason_code == "budget_exceeded_club"
    assert t.center.submit(work_order("wo-test-0001", "P3")).status == "deduplicated"  # costs nothing
    assert t.center.store.spent("downtown") == 500_000 and t.center.store.spent("westside") == 0


@pytest.mark.parametrize("note", ["", "   ", "x" * 281])
def test_operator_notes_must_not_be_empty_or_long(t, note):
    who = (COMPLIANCE, t.credentials[COMPLIANCE])
    assert code_of(lambda: t.center.set_budget_cap(*who, "global", 1, note)) == "invalid_reason"


# --------------------------------------------------------------------------- failures


def failing(stage, error):
    def fault(at):
        if at == stage:
            raise error

    return fault


def dead_letter(t, request=None):
    t.center.fault = failing("before_write", TransientError("synthetic"))
    outcome = t.center.submit(request or work_order(priority="P3"))
    t.center.fault = None
    assert outcome.status == "dead_lettered"
    return str(outcome.execution_id)


def test_dead_letter_returns_its_spend_and_replay_charges_once(t):
    execution_id = dead_letter(t)
    assert t.center.store.spent("global") == 0
    entry = t.center.dead_letters.entries[0]
    assert (entry.key, entry.attempts, entry.reason) == ("wo-proof-0001", 1, "upstream_unavailable")
    assert len(t.center.dead_letters) == 1
    assert t.center.replay_dead_letter(GM, t.credentials[GM], execution_id, "x").status == "executed"
    assert t.center.store.spent("global") == 250_000 and len(t.center.dead_letters) == 0


def test_replay_passes_the_same_controls(t):
    execution_id = dead_letter(t)
    c, creds = t.center, t.credentials

    def replay(who=GM):
        return t.center.replay_dead_letter(who, creds[who], execution_id, "x")

    assert code_of(lambda: replay(GM_WEST)) == "operator_not_authorized"
    c.set_kill_switch(COMPLIANCE, creds[COMPLIANCE], "downtown", engaged=True, reason="x")
    assert code_of(replay) == "kill_switch_club"
    c.set_kill_switch(COMPLIANCE, creds[COMPLIANCE], "downtown", engaged=False, reason="x")
    c.set_budget_cap(COMPLIANCE, creds[COMPLIANCE], "global", 0, "x")
    assert code_of(replay) == "budget_exceeded_global"
    c.set_budget_cap(COMPLIANCE, creds[COMPLIANCE], "global", 1, "x")
    t.restart(policy_version="ironcrest-control-v2")
    assert code_of(replay) == "policy_version_mismatch"
    t.restart()
    assert replay().status == "executed" and len(t.center.backoffice) == 1


def test_concurrent_replays_write_once(t):
    execution_id = dead_letter(t)
    barrier = threading.Barrier(5)

    def run(_):
        barrier.wait()
        try:
            return t.center.replay_dead_letter(GM, t.credentials[GM], execution_id, "x").status
        except ControlRefused as exc:
            return exc.code

    with ThreadPoolExecutor(5) as pool:
        results = list(pool.map(run, range(5)))
    assert results.count("executed") == 1 and len(t.center.backoffice) == 1


def test_open_circuit_dead_letters_without_calling_upstream(t):
    for number in range(3):
        dead_letter(t, work_order(f"wo-test-000{number}", "P3"))
    outcome = t.center.submit(work_order("wo-test-0009", "P3"))
    assert (outcome.status, outcome.reason_code) == ("dead_lettered", "circuit_open")
    t.clock.advance(30_000)
    assert t.center.replay_dead_letter(GM, t.credentials[GM], str(outcome.execution_id), "x").status == "executed"


def die_in(t, monkeypatch, obj, name, *, after=False):
    """Kill the process when ``obj.name`` is called, then restart on the same files."""
    original = getattr(obj, name)

    def killed(*args, **kwargs):
        if after:
            original(*args, **kwargs)
        raise ProcessDied

    monkeypatch.setattr(obj, name, killed)
    with pytest.raises(ProcessDied):
        t.center.submit(work_order(priority="P3"))
    monkeypatch.undo()
    t.restart()


@pytest.mark.parametrize(
    ("part", "name", "after", "written"),
    [
        ("idempotency", "claim", False, 0),  # admitted, nothing claimed
        ("idempotency", "claim", True, 0),  # claimed, nothing written
        ("backoffice", "write", True, 1),  # written, claim still pending
        ("idempotency", "complete", True, 1),  # claim complete, result not recorded
    ],
)
def test_process_death_at_every_step_recovers_to_one_write(t, monkeypatch, part, name, after, written):
    die_in(t, monkeypatch, getattr(t.center, part), name, after=after)
    retry = t.center.submit(work_order(priority="P3"))
    assert retry.status == "write_status_unknown" and retry.result.error_code == "write_status_unknown"
    act = (GM, t.credentials[GM], str(retry.execution_id), "x")
    assert code_of(lambda: t.center.replay_dead_letter(*act)) == "write_status_unknown"
    assert code_of(lambda: t.center.reconcile_pending_write(*act)) == "write_may_be_in_flight"
    t.clock.advance(RECONCILE_GRACE_MS)
    settled = t.center.reconcile_pending_write(*act)
    assert len(t.center.backoffice) == written  # reconciling never writes
    if written:
        assert settled.status == "executed"
    else:
        assert settled.status == "dead_lettered" and t.center.store.spent("global") == 0
        assert t.center.replay_dead_letter(*act).status == "executed"
    assert code_of(lambda: t.center.reconcile_pending_write(*act)) == "nothing_to_reconcile"
    assert t.center.submit(work_order(priority="P3")).status == "deduplicated"
    assert len(t.center.backoffice) == 1 and t.center.store.spent("global") == 250_000


def test_reconciliation_needs_authority_and_refuses_contradictions(t):
    t.center.fault = failing("after_write", TimeoutError())
    execution_id = str(t.center.submit(work_order(priority="P3")).execution_id)
    t.center.fault = None
    west = (GM_WEST, t.credentials[GM_WEST], execution_id, "x")
    assert code_of(lambda: t.center.reconcile_pending_write(*west)) == "operator_not_authorized"
    own = (GM, t.credentials[GM], execution_id, "x")
    execution = t.center.store.execution(execution_id)
    # The claim says that the write finished, but the back office has lost the record.
    claim = t.center.idempotency.peek(execution["scope_key"], engine._fingerprint(execution))
    t.center.idempotency.complete(execution["scope_key"], claim.token, {"record_id": "WO-0001"})
    db = sqlite3.connect(t.directory / "backoffice.sqlite")
    db.execute("DELETE FROM records")
    db.commit()
    db.close()
    assert code_of(lambda: t.center.reconcile_pending_write(*own)) == "records_disagree"
    assert t.center.store.execution(execution_id)["status"] == "unknown"


def record(office, attempt, reference="ref"):
    return office.write(
        reference=reference, attempt=attempt, tool_name="create_work_order", club_id="downtown", subject="x", note="x"
    )


def test_back_office_stores_one_record_per_reference(tmp_path):
    office, other = BackOffice(tmp_path / "b.sqlite"), BackOffice(tmp_path / "b.sqlite")
    first = record(office, 1)
    for attempt in (1, 2):  # an attempt that nobody revoked is refused by the unique key
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            record(other, attempt)
    assert other.revoke("ref", 1) == first
    assert len(office) == 1 and record(office, 1, "another")["record_id"] == "WO-0002"
    office.close()
    other.close()


def test_a_fence_is_durable_and_never_moves_back(tmp_path):
    office = BackOffice(tmp_path / "b.sqlite")
    assert office.revoke("ref", 2) is None and office.revoke("ref", 1) is None
    office.close()
    office = BackOffice(tmp_path / "b.sqlite")
    for attempt in (1, 2):
        with pytest.raises(WriteFenced):
            record(office, attempt)
    assert len(office) == 0
    record(office, 3)
    record(office, 1, "another")
    assert len(office) == 2
    office.close()


def test_a_write_and_a_revocation_that_race_never_both_win(tmp_path):
    writer, operator = BackOffice(tmp_path / "b.sqlite"), BackOffice(tmp_path / "b.sqlite")

    def write(reference, barrier):
        barrier.wait()
        try:
            return record(writer, 1, reference)
        except WriteFenced:
            return None

    def revoke(reference, barrier):
        barrier.wait()
        return operator.revoke(reference, 1)

    with ThreadPoolExecutor(2) as pool:
        for number in range(40):
            barrier = threading.Barrier(2)
            written = pool.submit(write, f"ref-{number}", barrier)
            found = pool.submit(revoke, f"ref-{number}", barrier)
            assert written.result() == found.result()  # both see the record, or neither does
    writer.close()
    operator.close()


@pytest.mark.parametrize("replayed_first", [False, True], ids=["resumes_before_replay", "resumes_after_replay"])
@pytest.mark.parametrize("stalled_at", ["claim", "write"])
def test_a_stalled_writer_never_adds_a_second_record(t, monkeypatch, stalled_at, replayed_first):
    """The first writer stalls in its own thread while another process reconciles and replays."""
    request = work_order()
    approval_id = t.approved(request)
    other = ControlCenter(t.directory, clock=t.clock)
    part = t.center.idempotency if stalled_at == "claim" else t.center.backoffice
    original = getattr(part, stalled_at)
    stalled, resume = threading.Event(), threading.Event()

    def stall(*args, **kwargs):
        stalled.set()
        assert resume.wait(30)
        return original(*args, **kwargs)

    monkeypatch.setattr(part, stalled_at, stall)
    try:
        with ThreadPoolExecutor(1) as pool:
            first = pool.submit(t.center.execute_approved, approval_id, request)
            try:
                assert stalled.wait(30)
                execution_id = str(other.submit(request).execution_id)
                act = (GM, t.credentials[GM], execution_id, "x")
                assert code_of(lambda: other.reconcile_pending_write(*act)) == "write_may_be_in_flight"
                t.clock.advance(RECONCILE_GRACE_MS)
                assert other.reconcile_pending_write(*act).status == "dead_lettered"
                if replayed_first:
                    assert other.replay_dead_letter(*act).status == "executed"
            finally:
                resume.set()
            late = first.result(30)
        assert late.status != "executed" and not late.result.ok
        assert len(other.backoffice) == (1 if replayed_first else 0)
        if (stalled_at, replayed_first) == ("claim", True):
            assert late.reason_code == "claim_already_held"  # the replay finished with this key
        else:
            assert (late.status, late.reason_code) == ("refused", "write_attempt_revoked")
            assert late.result.error_code == "upstream_unavailable"
            assert reasons(t)[-1] == "write_attempt_revoked"
        if not replayed_first:  # the late writer left no claim behind to block this
            assert other.replay_dead_letter(*act).status == "executed"
        assert other.submit(request).status == "deduplicated"
        assert len(other.backoffice) == 1 and other.store.spent("global") == 250_000
        assert other.store.execution(execution_id)["attempts"] == 2
    finally:
        other.close()


@pytest.mark.parametrize("paused_at", ["before_write", "after_write"])
def test_a_stale_reconciliation_does_not_disturb_an_active_replay(t, monkeypatch, paused_at):
    """One operator's reconciliation pauses just before it looks at the claim of attempt 1.

    Meanwhile another operator tries to reconcile the same attempt and to start attempt 2, which
    stops between its claim and its write, or between its write and completing its claim.
    """
    die_in(t, monkeypatch, t.center.idempotency, "claim", after=True)
    t.clock.advance(RECONCILE_GRACE_MS)
    request = work_order(priority="P3")
    execution_id = str(t.center.submit(request).execution_id)
    act = (GM, t.credentials[GM], execution_id, "x")
    other = ControlCenter(t.directory, clock=t.clock)
    other.store._db.execute("PRAGMA busy_timeout = 0")  # report a held lock at once instead of waiting
    paused, resume = threading.Event(), threading.Event()
    replays, blocked = [], []

    def pause(stage):
        if stage == paused_at:
            paused.set()
            assert resume.wait(30)

    other.fault = pause
    peek = t.center.idempotency.peek

    with ThreadPoolExecutor(1) as pool:

        def start_replay():
            replays.append(pool.submit(other.replay_dead_letter, *act))
            assert paused.wait(30)

        def peek_late(*args):
            try:
                other.reconcile_pending_write(*act)
                start_replay()
            except sqlite3.OperationalError as exc:
                blocked.append(str(exc))
            return peek(*args)

        monkeypatch.setattr(t.center.idempotency, "peek", peek_late)
        try:
            try:
                stale = t.center.reconcile_pending_write(*act).status
            except ControlRefused as exc:
                stale = exc.code
            monkeypatch.undo()
            if not replays:
                start_replay()
            running = t.center.store.execution(execution_id)
            claim = t.center.idempotency.peek(running["scope_key"], engine._fingerprint(running))
            late = code_of(lambda: t.center.reconcile_pending_write(*act))
        finally:
            resume.set()
        replayed = replays[0].result(30)
    try:
        assert (replayed.status, replayed.reason_code) == ("executed", "written_once")
        assert claim is not None and claim.status == "pending"  # attempt 2 kept its claim
        assert blocked == ["database is locked"] and stale == "dead_lettered"
        assert late == "write_may_be_in_flight"
        execution = t.center.store.execution(execution_id)
        assert (execution["status"], execution["attempts"]) == ("succeeded", 2)
        assert t.center.submit(request).status == "deduplicated"
        assert len(t.center.backoffice) == 1 and t.center.store.spent("global") == 250_000
        assert "result_not_recorded" not in reasons(t)
    finally:
        other.close()


@pytest.mark.parametrize("written", [False, True], ids=["no_record", "record_exists"])
def test_a_reconciliation_that_dies_halfway_can_be_repeated(t, monkeypatch, written):
    """The process dies after it settled the claim and before the control store commits."""
    die_in(t, monkeypatch, t.center.backoffice, "write", after=written)
    t.clock.advance(RECONCILE_GRACE_MS)
    request = work_order(priority="P3")
    act = (GM, t.credentials[GM], str(t.center.submit(request).execution_id), "x")
    settle = t.center._settle_claim

    def settle_then_die(execution):
        settle(execution)
        raise ProcessDied

    monkeypatch.setattr(t.center, "_settle_claim", settle_then_die)
    with pytest.raises(ProcessDied):
        t.center.reconcile_pending_write(*act)
    monkeypatch.undo()
    t.restart()
    assert t.center.store.execution(act[2])["status"] == "executing"
    assert code_of(lambda: t.center.replay_dead_letter(*act)) == "write_status_unknown"
    assert t.center.reconcile_pending_write(*act).status == ("executed" if written else "dead_lettered")
    if not written:
        assert t.center.replay_dead_letter(*act).status == "executed"
    assert t.center.submit(request).status == "deduplicated"
    assert len(t.center.backoffice) == 1 and t.center.store.spent("global") == 250_000


def test_a_failure_while_recording_the_result_is_reported_as_unknown(t, monkeypatch):
    def locked(*_args):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(t.center.idempotency, "complete", locked)
    outcome = t.center.submit(work_order(priority="P3"))
    assert outcome.status == "write_status_unknown" and len(t.center.backoffice) == 1


def test_every_step_is_audited(t):
    request = work_order()
    approval_id = t.approved(request)
    t.center.execute_approved(approval_id, request)
    entries = [e for e in t.center.store.audit_entries() if e.actor != "system"]
    assert [(e.event, e.outcome) for e in entries] == [
        ("policy_decision", "require_approval"),
        ("approval_requested", "pending"),
        ("approval_decided", "approved"),
        ("approval_consumed", "consumed"),
        ("execution_admitted", "admitted"),
        ("execution_result", "executed"),
    ]
    assert entries[2].actor == GM and entries[2].subject_id == approval_id
    assert entries[0].detail["rule_ids"] == ["approve-urgent-work-order"]
    assert entries[0].detail["policy_fingerprint"] == t.center.gateway.policy_fingerprint


def test_a_forbidden_request_is_audited_with_the_fingerprint_of_the_rules_that_decided(t):
    t.center.gateway = drifted(PolicyRule("stop", "forbid", "work_orders_paused"))
    assert t.center.submit(work_order()).reason_code == "work_orders_paused"
    (entry,) = [e for e in t.center.store.audit_entries() if e.event == "policy_decision"]
    assert entry.detail["policy_fingerprint"] == t.center.gateway.policy_fingerprint
    assert entry.detail["policy_fingerprint"] != PolicyGateway().policy_fingerprint


# --------------------------------------------------------------------------- read-only views


def test_a_snapshot_refuses_every_change_and_the_store_can_write_afterwards(t):
    with pytest.raises(sqlite3.OperationalError, match="readonly"), t.center.store.snapshot() as tx:
        tx.audit("x", "system", "ok", "x")
    assert t.center.submit(work_order()).status == "pending_approval"


def test_the_overview_counts_an_overdue_approval_as_expired_without_storing_it(t):
    approval_id = str(t.center.submit(work_order()).approval_id)
    assert t.center.store.overview()["approvals"] == {"pending": 1}
    t.clock.advance(APPROVAL_TTL_MS - 1)
    assert t.center.store.overview()["approvals"] == {"pending": 1}
    t.clock.advance(1)
    assert t.center.store.overview()["approvals"] == {"expired": 1}
    assert t.center.store.approvals_page(10, 0, status="expired")[0] == 1
    assert t.center.store.approval(approval_id)["status"] == "pending"


def test_the_overview_has_no_credential_material(t):
    (first, *_) = t.center.store.overview()["operators"]
    assert set(first) == {"operator_id", "role", "club_id"}


def test_an_approval_page_takes_the_decision_from_the_attempt_that_was_allowed(t):
    approval_id = str(t.center.submit(work_order()).approval_id)
    assert code_of(lambda: t.center.approve(GM_WEST, t.credentials[GM_WEST], approval_id, "Mine")) == (
        "operator_not_authorized"
    )
    t.clock.advance(5)
    t.center.approve(GM, t.credentials[GM], approval_id, "Needed today")
    total, (row,) = t.center.store.approvals_page(10, 0)
    assert (total, row["status"], row["decided_by"], row["decision_reason"]) == (1, "approved", GM, "Needed today")
    assert row["decided_at_ms"] == row["created_at_ms"] + 5
    assert row["rule_ids"] == ["approve-urgent-work-order"]


def test_execution_and_audit_pages_are_filtered_and_newest_first(t):
    for n in range(3):
        t.center.submit(work_order(f"wo-page-{n:04d}", priority="P3"))
        t.clock.advance(1)
    total, rows = t.center.store.executions_page(2, 0)
    assert total == 3 and len(rows) == 2 and rows[0]["updated_at_ms"] > rows[1]["updated_at_ms"]
    assert t.center.store.executions_page(2, 2)[1][0]["updated_at_ms"] < rows[1]["updated_at_ms"]
    assert t.center.store.executions_page(2, 0, status="unknown") == (0, [])
    total, rows = t.center.store.audit_page(200, 0, event="execution_admitted")
    assert total == 3 and [r["seq"] for r in rows] == sorted((r["seq"] for r in rows), reverse=True)


def test_operators_are_enrolled_together_or_not_at_all(tmp_path):
    center = ControlCenter(tmp_path / "new")
    try:
        seen = []

        def fail(issued):
            seen.append(issued)
            raise KeyboardInterrupt

        with pytest.raises(KeyboardInterrupt):
            center.enroll_operators(iterations=FAST, show=fail)
        assert len(seen[0]) == 3 and center.store.overview()["operators"] == []
        shown = []
        assert center.enroll_operators(iterations=FAST, show=shown.append) == shown[0]
        assert len(center.store.overview()["operators"]) == 3
    finally:
        center.close()
