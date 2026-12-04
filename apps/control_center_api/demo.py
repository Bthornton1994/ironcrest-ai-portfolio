"""Synthetic demo records, made by the same steps as real requests."""

from __future__ import annotations

from contracts.models import ClubId, Principal
from control_center.engine import ControlCenter, ControlRequest, Outcome
from policy_guard import TransientError


def seed_demo(center: ControlCenter) -> None:
    """A request to approve in each kind, a failure to replay, one to reconcile, a success and a refusal.

    The two failures come first. The success after them resets the circuit breaker's failure count.
    """
    replayable = _work_order("westside", "WS-ROWER-01", "P3", "Rower chain slips")
    _expect("dead_lettered", _failing(center, "before_write", replayable))
    uncertain = _work_order("harbor", "HB-CABLE-01", "P3", "Replace the worn cable")
    _expect("write_status_unknown", _failing(center, "after_write", uncertain))
    _expect("executed", center.submit(_work_order("downtown", "DT-RACK-01", "P3", "Tighten the loose rack bolts")))

    urgent = _work_order("downtown", "DT-TREADMILL-01", "P1", "Belt slips under load; take out of service")
    _expect("pending_approval", center.submit(urgent))
    compliance = Principal(role="corporate_compliance", club_id="downtown")
    vendor = {"vendor": "Synthetic Treadmills"}
    export = ControlRequest("agent:triage-bot", compliance, "export_vendor_rate_card", vendor, "demo-export-0001")
    _expect("pending_approval", center.submit(export))

    staff = Principal(role="club_staff", club_id="downtown")
    email = {"to": "someone@vendor.example", "subject": "Rates", "body": "Please send the rate card"}
    _expect("refused", center.submit(ControlRequest("agent:triage-bot", staff, "send_external_email", email)))


def _work_order(club: ClubId, asset_id: str, priority: str, summary: str) -> ControlRequest:
    arguments = {
        "club_id": club,
        "asset_id": asset_id,
        "priority": priority,
        "summary": summary,
        "idempotency_key": f"demo-{asset_id.lower()}",
    }
    caller = Principal(role="club_staff", club_id=club)
    return ControlRequest("agent:triage-bot", caller, "create_work_order", arguments)


def _failing(center: ControlCenter, stage: str, request: ControlRequest) -> Outcome:
    def fault(at: str) -> None:
        if at == stage:
            raise TransientError("synthetic demo failure")

    center.fault = fault
    try:
        return center.submit(request)
    finally:
        center.fault = None


def _expect(status: str, outcome: Outcome) -> None:
    if outcome.status != status:
        raise RuntimeError(f"demo seeding expected {status}, got {outcome.status} ({outcome.reason_code})")
