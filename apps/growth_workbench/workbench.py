"""Retention summary and review queue over the synthetic members, as a simulated principal.

The host supplies the ``Principal``; nothing here authenticates it. Every refusal is decided from the
principal and the request alone, before any member record is read, except ``invalid_dataset``, which
only an in-scope record, or a source that is a string or mapping rather than records, can cause. Records of clubs outside the caller's scope are dropped before
validation, scoring, ranking or note handling, so adding, changing or corrupting them cannot change
what this caller gets back. That covers what is returned, not how long it takes.

Roles:

- ``club_staff``: the aggregate summary of their own club. The member-level queue is refused.
- ``club_manager``: the summary and the queue of their own club.
- ``corporate_compliance``: the summary and the queue of every club, or of one club, read-only.

Risk is a fixed points rule over four signals (visit drop, inactivity, failed payments, early tenure),
not a trained churn model, and the actions are not measured: no uplift or retention effect is claimed.
Notes are never scored. A note shown in the queue goes through the shared pattern filters first.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Literal

from pydantic import ValidationError

from contracts.models import CLUB_IDS, ROLES, ClubId, Principal, Role, Strict
from policy_guard import quarantine_untrusted, redact_pii
from synthetic_data.retention import COHORTS, Cohort, MemberId, MemberRecord, MemberStatus, Tier, generate_retention

SCHEMA_VERSION = 1
# Cohort rows with fewer members than this show no counts. Totals are still shown, so a reader who
# knows every other row can work a hidden row out; this keeps small groups out of sight, nothing more.
MIN_COHORT_SIZE = 5

METHOD = (
    "Fixed rules on synthetic data, not a trained model. Risk points: visits in the last 4 weeks at most "
    "half of the 4 weeks before +30; no visit for 21+ days +30 (14-20 days +15); 2+ failed payments in 90 "
    "days +25 (one +10); under 3 months of tenure +10; frozen +5; capped at 100. High is 60+, medium 30-59. "
    "Actions, first match wins: under 30 points no action; any failed payment in 90 days billing grace "
    "reminder; active, no visit for 21+ days and 12+ months of tenure freeze offer; otherwise manager "
    "check-in. Visits at other clubs and notes are not counted. Actions are suggestions for a person to "
    "approve; their effect on retention is not measured."
)

RefusalCode = Literal["invalid_principal", "invalid_club", "role_not_allowed", "forbidden_club_scope", "invalid_dataset"]
Signal = Literal["visits_halved", "inactive_21d", "inactive_14d", "repeated_failed_payments", "failed_payment", "early_tenure", "frozen"]
Band = Literal["high", "medium", "low"]
Action = Literal["manager_check_in", "billing_grace_reminder", "freeze_offer", "no_action"]
BANDS: tuple[Band, ...] = ("high", "medium", "low")
ACTIONS: tuple[Action, ...] = ("manager_check_in", "billing_grace_reminder", "freeze_offer", "no_action")
STATUSES: tuple[MemberStatus, ...] = ("active", "frozen", "cancelled")
QUEUE_ROLES: tuple[Role, ...] = ("club_manager", "corporate_compliance")


class GrowthRefused(Exception):
    """Nothing was computed. ``code`` is a fixed string, never caller or member text."""

    def __init__(self, code: RefusalCode):
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------------------ scoring


def score(member: MemberRecord) -> tuple[int, tuple[Signal, ...]]:
    """Risk points and the signals that earned them, in a fixed order."""
    signals: list[Signal] = []
    if member.visits_prior_4w > 0 and member.visits_last_4w * 2 <= member.visits_prior_4w:
        signals.append("visits_halved")
    if member.days_since_last_visit >= 21:
        signals.append("inactive_21d")
    elif member.days_since_last_visit >= 14:
        signals.append("inactive_14d")
    if member.failed_payments_90d >= 2:
        signals.append("repeated_failed_payments")
    elif member.failed_payments_90d == 1:
        signals.append("failed_payment")
    if member.tenure_months < 3:
        signals.append("early_tenure")
    if member.status == "frozen":
        signals.append("frozen")
    points = {
        "visits_halved": 30, "inactive_21d": 30, "inactive_14d": 15, "repeated_failed_payments": 25,
        "failed_payment": 10, "early_tenure": 10, "frozen": 5,
    }
    return min(100, sum(points[s] for s in signals)), tuple(signals)


def band(points: int) -> Band:
    return "high" if points >= 60 else "medium" if points >= 30 else "low"


def action(member: MemberRecord, points: int) -> Action:
    """First matching rule wins."""
    if points < 30:
        return "no_action"
    if member.failed_payments_90d >= 1:
        return "billing_grace_reminder"
    if member.status == "active" and member.days_since_last_visit >= 21 and member.tenure_months >= 12:
        return "freeze_offer"
    return "manager_check_in"


# ----------------------------------------------------------------------------- access


def _trusted_principal(principal: object) -> tuple[Role, ClubId]:
    # ``model_construct`` and ``model_copy`` skip validation, so the fields are checked again.
    if type(principal) is not Principal:
        raise GrowthRefused("invalid_principal")
    role, club_id = (principal.__dict__.get(name) for name in ("role", "club_id"))
    if type(role) is not str or role not in ROLES or type(club_id) is not str or club_id not in CLUB_IDS:
        raise GrowthRefused("invalid_principal")
    return role, club_id  # type: ignore[return-value]


def scope_for(principal: object, target_club: object, *, member_level: bool) -> tuple[ClubId, ...]:
    """The clubs this request may read, or a refusal. Reads no member data."""
    role, home = _trusted_principal(principal)
    if target_club is not None and (type(target_club) is not str or target_club not in CLUB_IDS):
        raise GrowthRefused("invalid_club")
    if member_level and role not in QUEUE_ROLES:
        raise GrowthRefused("role_not_allowed")
    if role == "corporate_compliance":
        return CLUB_IDS if target_club is None else (target_club,)  # type: ignore[return-value]
    if target_club is not None and target_club != home:
        raise GrowthRefused("forbidden_club_scope")
    return (home,)


def _club_in(club_id: object, clubs: tuple[ClubId, ...]) -> bool:
    return type(club_id) is str and club_id in clubs


def _scoped_members(members: Iterable[MemberRecord] | None, clubs: tuple[ClubId, ...]) -> list[MemberRecord]:
    """The in-scope records, validated. Only these can make the data invalid: a fault in any other
    record must not be visible to this caller. Objects that are not ``MemberRecord`` are skipped for
    every caller, since their club cannot be trusted, and so are records whose club is not a plain
    ``str``: only a ``str`` is compared with the scope, so no custom equality can let a record in."""
    source = generate_retention() if members is None else members
    # A string or mapping is iterable but is not a collection of records.
    if isinstance(source, (str, bytes, bytearray, dict)):
        raise GrowthRefused("invalid_dataset")
    try:
        candidates = [m for m in source if type(m) is MemberRecord and _club_in(m.__dict__.get("club_id"), clubs)]
    except TypeError:
        raise GrowthRefused("invalid_dataset") from None
    try:
        scoped = [MemberRecord.model_validate(dict(m.__dict__)) for m in candidates]
    except ValidationError:
        raise GrowthRefused("invalid_dataset") from None
    if len({m.member_id for m in scoped}) != len(scoped):
        raise GrowthRefused("invalid_dataset")
    return scoped


# ---------------------------------------------------------------------------- summary


class CohortRow(Strict):
    cohort: Cohort
    suppressed: bool  # fewer than MIN_COHORT_SIZE members: the counts below are None
    members: int | None
    cancelled: int | None
    high_risk: int | None


class SummaryResponse(Strict):
    schema_version: Literal[1] = SCHEMA_VERSION
    scope_clubs: tuple[ClubId, ...]
    members: int
    by_status: dict[MemberStatus, int]
    risk_bands: dict[Band, int]  # members not cancelled
    suggested_actions: dict[Action, int]  # members not cancelled
    cohorts: tuple[CohortRow, ...]
    min_cohort_size: int = MIN_COHORT_SIZE
    method: str = METHOD
    synthetic: Literal[True] = True
    identity: Literal["simulated"] = "simulated"


def _cohort_row(cohort: Cohort, rows: list[MemberRecord]) -> CohortRow:
    if len(rows) < MIN_COHORT_SIZE:
        return CohortRow(cohort=cohort, suppressed=True, members=None, cancelled=None, high_risk=None)
    open_rows = [m for m in rows if m.status != "cancelled"]
    return CohortRow(
        cohort=cohort,
        suppressed=False,
        members=len(rows),
        cancelled=len(rows) - len(open_rows),
        high_risk=sum(band(score(m)[0]) == "high" for m in open_rows),
    )


def summary(
    principal: Principal, *, target_club: str | None = None, members: Iterable[MemberRecord] | None = None
) -> SummaryResponse:
    """Aggregate counts for the clubs in scope; no member ID or note."""
    clubs = scope_for(principal, target_club, member_level=False)
    scoped = _scoped_members(members, clubs)
    open_members = [m for m in scoped if m.status != "cancelled"]
    points = [score(m)[0] for m in open_members]
    bands = Counter(band(p) for p in points)
    actions = Counter(action(m, p) for m, p in zip(open_members, points, strict=True))
    statuses = Counter(m.status for m in scoped)
    return SummaryResponse(
        scope_clubs=clubs,
        members=len(scoped),
        by_status={s: statuses[s] for s in STATUSES},
        risk_bands={b: bands[b] for b in BANDS},
        suggested_actions={a: actions[a] for a in ACTIONS},
        cohorts=tuple(_cohort_row(c, [m for m in scoped if m.join_cohort == c]) for c in COHORTS),
    )


# ------------------------------------------------------------------------------ queue


class QueueEntry(Strict):
    member_id: MemberId
    club_id: ClubId
    tier: Tier
    risk_score: int
    risk_band: Band
    signals: tuple[Signal, ...]
    suggested_action: Action
    human_approval_required: Literal[True] = True
    note: str | None  # the source note after the shared filters
    note_verbatim: bool  # True when there is no note or it is exactly the source
    note_removed_segments: int  # dropped for an instruction-like pattern; may include legitimate text
    note_redactions: int  # values masked as [REDACTED_...] for a personal-data pattern


class QueueResponse(Strict):
    schema_version: Literal[1] = SCHEMA_VERSION
    scope_clubs: tuple[ClubId, ...]
    entries: tuple[QueueEntry, ...]
    external_actions_taken: Literal[0] = 0  # the workbench sends and changes nothing
    method: str = METHOD
    synthetic: Literal[True] = True
    identity: Literal["simulated"] = "simulated"


def filtered_note(source: str | None) -> tuple[str | None, int, int]:
    """(text, removed segments, redactions). Same filters and order as the Document Assistant."""
    if source is None:
        return None, 0, 0
    quarantined = quarantine_untrusted(source)
    redacted = redact_pii(quarantined.text)
    return redacted.text, len(quarantined.flagged_segments), redacted.total


def queue_entry(member: MemberRecord) -> QueueEntry:
    points, signals = score(member)
    note, removed, redactions = filtered_note(member.note)
    return QueueEntry(
        member_id=member.member_id,
        club_id=member.club_id,
        tier=member.tier,
        risk_score=points,
        risk_band=band(points),
        signals=signals,
        suggested_action=action(member, points),
        note=note,
        note_verbatim=note == member.note,
        note_removed_segments=removed,
        note_redactions=redactions,
    )


def queue(
    principal: Principal, *, target_club: str | None = None, members: Iterable[MemberRecord] | None = None
) -> QueueResponse:
    """Members in scope who are not cancelled and have a suggested action, highest risk first, then by
    member ID. The order does not depend on the order of ``members``."""
    clubs = scope_for(principal, target_club, member_level=True)
    entries = [queue_entry(m) for m in _scoped_members(members, clubs) if m.status != "cancelled"]
    ranked = sorted((e for e in entries if e.suggested_action != "no_action"), key=lambda e: (-e.risk_score, e.member_id))
    return QueueResponse(scope_clubs=clubs, entries=tuple(ranked))
