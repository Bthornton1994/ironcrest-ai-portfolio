"""Simulated Ironcrest back-office services (100% synthetic) with fault injection."""

from __future__ import annotations

from dataclasses import dataclass, field

from contracts.models import FaultSpec, MaintenanceIncident, Principal
from policy_guard import (
    DeadLetterQueue,
    IdempotencyStore,
    RateLimitError,
    SimClock,
    SqliteIdempotencyStore,
    UpstreamTimeout,
)

REQUIRED_INCIDENT_FIELDS = ("asset_id", "severity", "summary")


class ClubScopeError(PermissionError):
    """The principal is not allowed to touch records of this club."""

    def __init__(self, principal: Principal, club_id: str):
        super().__init__(f"{principal.role}@{principal.club_id} may not access club '{club_id}'")
        self.club_id = club_id


def require_club_scope(principal: Principal, club_id: str) -> None:
    """Club staff and managers are scoped to their own club; corporate reads across clubs."""
    if not principal.may_access_club(club_id):
        raise ClubScopeError(principal, club_id)


@dataclass
class IngestReport:
    accepted: int
    duplicates: int
    incomplete: int


class IncidentStore:
    """Ingests webhook deliveries: dedupes by idempotency key, flags incomplete records."""

    def __init__(self, deliveries: tuple[MaintenanceIncident, ...] | list[MaintenanceIncident]):
        self._seen = IdempotencyStore()
        self.incidents: dict[str, MaintenanceIncident] = {}
        dup = incomplete = 0
        for record in deliveries:
            if record.idempotency_key in self._seen:
                dup += 1
                continue
            self._seen.put(record.idempotency_key, record.incident_id)
            self.incidents[record.incident_id] = record
            if self.missing_fields(record):
                incomplete += 1
        self.report = IngestReport(accepted=len(self.incidents), duplicates=dup, incomplete=incomplete)

    @staticmethod
    def missing_fields(record: MaintenanceIncident) -> list[str]:
        return [f for f in REQUIRED_INCIDENT_FIELDS if getattr(record, f) in (None, "")]

    def get(self, incident_id: str, *, principal: Principal) -> MaintenanceIncident | None:
        """Return the incident, or raise ``ClubScopeError`` if it belongs to another club.

        A missing id returns ``None``. Scope is checked against the stored record's club,
        never against a club the caller supplies.
        """
        record = self.incidents.get(incident_id)
        if record is not None:
            require_club_scope(principal, record.club_id)
        return record


@dataclass
class WorkOrderService:
    """Simulated work-order API. Idempotent by key unless the idempotency store is disabled.

    Pass a shared ``SqliteIdempotencyStore`` to deduplicate across service instances and
    restarts. Every write is club-scoped to the calling principal.
    """

    clock: SimClock
    fault: FaultSpec | None = None
    idempotency: IdempotencyStore | SqliteIdempotencyStore = field(default_factory=IdempotencyStore)
    writes: list[dict[str, object]] = field(default_factory=list)
    dlq: DeadLetterQueue = field(default_factory=DeadLetterQueue)
    calls: int = 0

    def create(self, payload: dict[str, object], *, principal: Principal) -> dict[str, object]:
        # Authorization first: a cross-club write is refused before any upstream call.
        require_club_scope(principal, str(payload["club_id"]))
        self.calls += 1
        self.clock.advance(60.0)
        kind = self.fault.kind if self.fault else None
        if kind == "rate_limit_429" and self.calls <= self.fault.repeat:  # type: ignore[union-attr]
            raise RateLimitError(retry_after_ms=self.fault.retry_after_ms)  # type: ignore[union-attr]
        if kind in ("timeout", "circuit_breaker"):
            self.clock.advance(2_000.0)
            raise UpstreamTimeout("work-order API timed out after 2000 ms")
        key = str(payload["idempotency_key"])
        prior = self.idempotency.get(key)
        if prior is not None:
            return {**prior, "deduplicated": True}
        record = {"work_order_id": f"WO-{len(self.writes) + 1:04d}", **payload}
        self.writes.append(record)
        result = {"work_order_id": record["work_order_id"], "deduplicated": False}
        self.idempotency.put(key, result)
        return result
