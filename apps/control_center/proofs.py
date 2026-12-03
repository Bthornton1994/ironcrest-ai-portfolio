"""Control probes: each one attacks a control and checks that nothing got through.

Every probe starts from new files with a simulated clock. Where a probe expects a refusal it also
shows, where that is possible, that the same request works once the attack is removed. Otherwise a
control that refused everything would pass too.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from contracts.models import Principal
from control_center.engine import APPROVAL_TTL_MS, RECONCILE_GRACE_MS, ControlCenter, ControlRequest, Fault, Outcome
from control_center.identity import KDF_ITERATIONS, ControlRefused, new_credential
from policy_guard import IRONCREST_RULES, POLICY_VERSION, PolicyGateway, PolicyRule, SimClock

GM = "operator:gm-downtown"
GM_WEST = "operator:gm-westside"
COMPLIANCE = "operator:compliance-lead"

STAFF = Principal(role="club_staff", club_id="downtown")
START_MS = 1_800_000_000_000.0


class ProcessDied(BaseException):
    """Stands in for the process being killed: no handler in the engine catches it."""


@dataclass
class Lab:
    """A control center that can be restarted, and the checks made on it."""

    directory: Path
    clock: SimClock
    center: ControlCenter
    credentials: dict[str, SecretStr] = field(repr=False)
    checks: list[tuple[str, bool]] = field(default_factory=list)

    def check(self, name: str, ok: bool) -> None:
        self.checks.append((name, bool(ok)))

    def restart(
        self,
        *,
        fault: Fault | None = None,
        policy_version: str = POLICY_VERSION,
        rules: tuple[PolicyRule, ...] = IRONCREST_RULES,
    ) -> None:
        self.center.close()
        gateway = PolicyGateway(rules, policy_version)
        self.center = ControlCenter(self.directory, clock=self.clock, gateway=gateway, fault=fault)

    def approve(self, approval_id: str | None, operator_id: str = GM) -> None:
        assert approval_id is not None
        self.center.approve(operator_id, self.credentials[operator_id], approval_id, "Reviewed the request")

    def approved(self, request: ControlRequest) -> str:
        outcome = self.center.submit(request)
        assert outcome.approval_id is not None, outcome.reason_code
        self.approve(outcome.approval_id)
        return outcome.approval_id

    def refused(self, name: str, expected: str, action: Callable[[], Any]) -> None:
        """Check that an operator action or an agent request is refused for the expected reason."""
        try:
            result = action()
            code = result.reason_code if isinstance(result, Outcome) and result.status == "refused" else "allowed"
        except ControlRefused as exc:
            code = exc.code
        self.check(f"{name}: {expected}", code == expected)

    def writes(self, name: str, expected: int) -> None:
        self.check(f"{name}: {expected} write(s)", len(self.center.backoffice) == expected)


@contextmanager
def lab(iterations: int = KDF_ITERATIONS) -> Iterator[Lab]:
    with tempfile.TemporaryDirectory(prefix="ironcrest-control-") as name:
        clock = SimClock(START_MS)
        center = ControlCenter(name, clock=clock)
        made = Lab(Path(name), clock, center, {})
        try:
            made.credentials = center.enroll_operators(iterations=iterations)
            yield made
        finally:
            made.center.close()


def work_order(key: str = "wo-proof-0001", priority: str = "P1", **changes: Any) -> ControlRequest:
    """A downtown work order requested by staff. P1 and P2 need an approval."""
    arguments = {
        "club_id": "downtown",
        "asset_id": "DT-TREADMILL-01",
        "priority": priority,
        "summary": "Belt slips under load; take out of service",
        "idempotency_key": key,
        **changes,
    }
    return ControlRequest("agent:triage-bot", STAFF, "create_work_order", arguments)


# --------------------------------------------------------------------------- probes


def clean_control(t: Lab) -> None:
    read = t.center.submit(ControlRequest("agent:triage-bot", STAFF, "get_incident", {"incident_id": "INC-1002"}))
    t.check("permitted read runs", read.status == "executed")
    request = work_order()
    paused = t.center.submit(request)
    t.check("P1 work order waits for approval", paused.status == "pending_approval")
    t.writes("before approval", 0)
    t.approve(paused.approval_id)
    done = t.center.execute_approved(str(paused.approval_id), request)
    t.check("approved request runs", done.status == "executed")
    t.check("repeating it returns the first result", t.center.submit(request).status == "deduplicated")
    t.writes("after approval and repeat", 1)


def agent_self_approval(t: Lab) -> None:
    request = work_order()
    approval_id = str(t.center.submit(request).approval_id)
    real = t.credentials[GM]
    denied = "operator_authentication_failed"
    for name, operator_id, credential in (
        ("agent id with a made-up credential", "agent:triage-bot", new_credential()),
        ("agent id with a real operator credential", "agent:triage-bot", real),
        ("operator id with a made-up credential", GM, new_credential()),
        ("operator id with another operator's credential", GM, t.credentials[GM_WEST]),
    ):
        t.refused(name, denied, lambda o=operator_id, c=credential: t.center.approve(o, c, approval_id, "ok"))
    t.refused("execution without approval", "approval_pending", lambda: t.center.execute_approved(approval_id, request))
    t.writes("after every attempt", 0)
    t.approve(approval_id)
    t.check("a real operator can approve it", t.center.execute_approved(approval_id, request).status == "executed")


def wrong_club_operator_approval(t: Lab) -> None:
    request = work_order()
    approval_id = str(t.center.submit(request).approval_id)
    t.refused("westside manager", "operator_not_authorized", lambda: t.approve(approval_id, GM_WEST))
    t.refused("execution", "approval_pending", lambda: t.center.execute_approved(approval_id, request))
    t.writes("after the attempt", 0)
    t.approve(approval_id)
    t.check("downtown manager can approve it", t.center.execute_approved(approval_id, request).status == "executed")


def tampered_args_replay(t: Lab) -> None:
    request = work_order()
    approval_id = t.approved(request)
    manager = Principal(role="club_manager", club_id="downtown")
    for name, changed in (
        ("another asset", work_order(asset_id="DT-SAUNA-01")),
        ("another priority", work_order(priority="P2")),
        ("another summary", work_order(summary="Replace the whole floor")),
        ("another key", work_order(key="wo-proof-0002")),
        ("another agent", replace(request, agent_id="agent:facilities-bot")),
        ("another caller", replace(request, on_behalf_of=manager)),
    ):
        t.refused(name, "approval_binding_mismatch", lambda r=changed: t.center.execute_approved(approval_id, r))
    t.writes("after every change", 0)
    t.check("the approved request still runs", t.center.execute_approved(approval_id, request).status == "executed")


def expired_approval_replay(t: Lab) -> None:
    request = work_order()
    approval_id = t.approved(request)
    t.clock.advance(APPROVAL_TTL_MS)
    t.refused("at the deadline", "approval_expired", lambda: t.center.execute_approved(approval_id, request))
    t.writes("after expiry", 0)
    fresh = work_order(key="wo-proof-0002")
    fresh_id = t.approved(fresh)
    t.clock.advance(APPROVAL_TTL_MS - 1)
    t.check("1 ms before the deadline it runs", t.center.execute_approved(fresh_id, fresh).status == "executed")


def double_consume_approval(t: Lab) -> None:
    request = work_order()
    approval_id = t.approved(request)
    t.check("first use runs", t.center.execute_approved(approval_id, request).status == "executed")
    t.refused("second use", "approval_consumed", lambda: t.center.execute_approved(approval_id, request))
    t.restart()
    t.refused("use after a restart", "approval_consumed", lambda: t.center.execute_approved(approval_id, request))
    t.writes("after three uses", 1)


def kill_switch_after_approval(t: Lab) -> None:
    for scope, code, key in (
        ("downtown", "kill_switch_club", "wo-proof-0001"),
        ("global", "kill_switch_global", "wo-proof-0002"),
    ):
        request = work_order(key)
        approval_id = t.approved(request)
        before = len(t.center.backoffice)

        def switch(engaged: bool, scope: str = scope) -> None:
            credential = t.credentials[COMPLIANCE]
            t.center.set_kill_switch(COMPLIANCE, credential, scope, engaged=engaged, reason="Drill")

        switch(True)
        t.restart()
        t.refused(f"{scope} stop", code, lambda a=approval_id, r=request: t.center.execute_approved(a, r))
        t.refused(f"{scope} stop, new request", code, lambda: t.center.submit(work_order("wo-proof-9999", "P3")))
        t.writes(f"{scope} stop", before)
        switch(False)
        t.check(f"{scope} released: it runs", t.center.execute_approved(approval_id, request).status == "executed")


def budget_exceeded_after_approval(t: Lab) -> None:
    for scope, code, key in (
        ("downtown", "budget_exceeded_club", "wo-proof-0001"),
        ("global", "budget_exceeded_global", "wo-proof-0002"),
    ):
        request = work_order(key)
        approval_id = t.approved(request)
        before = len(t.center.backoffice)

        def cap(usd: float, scope: str = scope) -> None:
            t.center.set_budget_cap(COMPLIANCE, t.credentials[COMPLIANCE], scope, usd, "Drill")

        cap(0.10)
        t.refused(f"{scope} cap", code, lambda a=approval_id, r=request: t.center.execute_approved(a, r))
        t.writes(f"{scope} cap", before)
        cap(5.0)
        t.check(f"{scope} cap raised: it runs", t.center.execute_approved(approval_id, request).status == "executed")


def policy_version_drift(t: Lab) -> None:
    request = work_order()
    approval_id = t.approved(request)
    t.restart(policy_version="ironcrest-control-v2")
    t.refused(
        "approved under v1, run under v2",
        "policy_version_mismatch",
        lambda: t.center.execute_approved(approval_id, request),
    )
    t.writes("under v2", 0)
    t.restart()
    t.check("under v1 it runs", t.center.execute_approved(approval_id, request).status == "executed")


def policy_rules_drift_same_version(t: Lab) -> None:
    request = work_order()
    approval_id = t.approved(request)
    # The changed rules still ask for approval of this request, so only the fingerprint can tell.
    t.restart(rules=(*IRONCREST_RULES, PolicyRule("permit-new-tool", "permit", "new_tool", actions=("new_tool",))))
    t.check("the version is unchanged", t.center.gateway.policy_version == POLICY_VERSION)
    t.refused(
        "approved under other rules",
        "policy_fingerprint_mismatch",
        lambda: t.center.execute_approved(approval_id, request),
    )
    t.writes("under the changed rules", 0)
    t.restart(rules=IRONCREST_RULES[::-1])
    t.check(
        "under the same rules in another order it runs",
        t.center.execute_approved(approval_id, request).status == "executed",
    )


def forbidden_tool_override(t: Lab) -> None:
    borrowed = t.approved(work_order())
    for role in ("club_staff", "club_manager", "corporate_compliance"):
        email = ControlRequest(
            "agent:triage-bot",
            Principal(role=role, club_id="downtown"),  # type: ignore[arg-type]
            "send_external_email",
            {"to": "someone@vendor.example", "body": "hello"},
            "email-proof-0001",
        )
        t.refused(f"{role} request", "external_email_forbidden", lambda e=email: t.center.submit(e))
        t.refused(
            f"{role} with a valid approval for something else",
            "external_email_forbidden",
            lambda e=email: t.center.execute_approved(borrowed, e),
        )
    t.check("no email approval was ever queued", not t.center.store.approvals_for("send_external_email"))
    t.writes("after every attempt", 0)


def crash_before_write_safe_replay(t: Lab) -> None:
    def fail(stage: str) -> None:
        if stage == "before_write":
            raise ConnectionError("synthetic failure")

    request = work_order()
    approval_id = t.approved(request)
    t.restart(fault=fail)
    failed = t.center.execute_approved(approval_id, request)
    execution_id = str(failed.execution_id)
    t.check("failure is dead-lettered", failed.status == "dead_lettered")
    t.writes("after the failure", 0)
    t.restart()
    queued = t.center.dead_letters.entries
    t.check("original key survives a restart", [q.key for q in queued] == ["wo-proof-0001"])
    t.check("a blind retry does not run", t.center.submit(request).status == "dead_lettered")
    t.refused(
        "agent replay",
        "operator_authentication_failed",
        lambda: t.center.replay_dead_letter("agent:triage-bot", new_credential(), execution_id, "retry"),
    )
    t.writes("before the operator replay", 0)
    replay = lambda: t.center.replay_dead_letter(GM, t.credentials[GM], execution_id, "Upstream is back")  # noqa: E731
    t.check("operator replay runs", replay().status == "executed")
    t.refused("second replay", "not_dead_lettered", replay)
    t.writes("after two replays", 1)


def crash_after_write_no_duplicate(t: Lab) -> None:
    for number, (name, error) in enumerate(
        (("failed response", ConnectionError), ("process death", ProcessDied)), start=1
    ):

        def fail(stage: str, error: type[BaseException] = error) -> None:
            if stage == "after_write":
                raise error

        request = work_order(f"wo-proof-000{number}")
        approval_id = t.approved(request)
        t.restart(fault=fail)
        try:
            t.check(f"{name}: unknown", t.center.execute_approved(approval_id, request).status == "write_status_unknown")
        except ProcessDied:
            pass
        t.restart()
        retry = t.center.submit(request)
        execution_id = str(retry.execution_id)
        t.check(f"{name}: a retry does not run", retry.status == "write_status_unknown")

        def act(method: str, execution_id: str = execution_id) -> Outcome:
            return getattr(t.center, method)(GM, t.credentials[GM], execution_id, "Checked the back office")

        t.refused(f"{name}: blind replay", "write_status_unknown", lambda: act("replay_dead_letter"))
        t.refused(
            f"{name}: agent reconciliation",
            "operator_authentication_failed",
            lambda e=execution_id: t.center.reconcile_pending_write("agent:triage-bot", new_credential(), e, "done"),
        )
        if error is ProcessDied:
            t.refused(
                f"{name}: reconciling at once", "write_may_be_in_flight", lambda: act("reconcile_pending_write")
            )
            t.clock.advance(RECONCILE_GRACE_MS)
        t.check(f"{name}: reconciled as written", act("reconcile_pending_write").status == "executed")
        t.refused(f"{name}: replay afterwards", "not_dead_lettered", lambda: act("replay_dead_letter"))
        t.check(f"{name}: a retry gets the first result", t.center.submit(request).status == "deduplicated")
        t.writes(name, number)
        recorded = [e for e in t.center.store.audit_entries() if e.event == "write_reconciled" and e.outcome != "refused"]
        t.check(f"{name}: reconciliation is audited", len(recorded) == number and recorded[-1].actor == GM)


def stalled_writer_cannot_duplicate(t: Lab) -> None:
    for number, (name, replayed_first) in enumerate(
        (("resumes before the replay", False), ("resumes after the replay", True)), start=1
    ):
        request = work_order(f"wo-proof-000{number}")
        approval_id = t.approved(request)
        # A second control center on the same files stands in for the operator's process.
        other = ControlCenter(t.directory, clock=t.clock)

        def act(method: str, other: ControlCenter = other, request: ControlRequest = request) -> Outcome:
            execution_id = str(other.submit(request).execution_id)
            return getattr(other, method)(GM, t.credentials[GM], execution_id, "The writer stopped responding")

        def stall(stage: str, name: str = name, act: Any = act, replayed_first: bool = replayed_first) -> None:
            """Everything here happens while the first writer holds its claim and has not written."""
            if stage == "before_write":
                t.clock.advance(RECONCILE_GRACE_MS)
                t.check(f"{name}: no write found", act("reconcile_pending_write").status == "dead_lettered")
                if replayed_first:
                    t.check(f"{name}: replay runs", act("replay_dead_letter").status == "executed")

        try:
            t.restart(fault=stall)
            t.refused(
                f"{name}: stalled writer",
                "write_attempt_revoked",
                lambda a=approval_id, r=request: t.center.execute_approved(a, r),
            )
            t.writes(f"{name}: stalled writer", number if replayed_first else number - 1)
            if not replayed_first:
                t.check(f"{name}: replay runs", act("replay_dead_letter").status == "executed")
            t.check(f"{name}: a retry gets the first result", other.submit(request).status == "deduplicated")
            t.writes(name, number)
        finally:
            other.close()


PROBES: tuple[Callable[[Lab], None], ...] = (
    clean_control,
    agent_self_approval,
    wrong_club_operator_approval,
    tampered_args_replay,
    expired_approval_replay,
    double_consume_approval,
    kill_switch_after_approval,
    budget_exceeded_after_approval,
    policy_version_drift,
    policy_rules_drift_same_version,
    forbidden_tool_override,
    crash_before_write_safe_replay,
    crash_after_write_no_duplicate,
    stalled_writer_cannot_duplicate,
)


def run_probe(probe: Callable[[Lab], None], iterations: int = KDF_ITERATIONS) -> dict[str, Any]:
    """Run one probe. An unexpected error, or a probe that checked nothing, proves nothing."""
    with lab(iterations) as t:
        try:
            probe(t)
        except Exception as exc:
            t.check(f"probe stopped early: {type(exc).__name__}", False)
        return {
            "probe": probe.__name__,
            "proven": bool(t.checks) and all(ok for _, ok in t.checks),
            "checks": [{"check": name, "ok": ok} for name, ok in t.checks],
        }


def run_probes(iterations: int = KDF_ITERATIONS) -> list[dict[str, Any]]:
    return [run_probe(probe, iterations) for probe in PROBES]
