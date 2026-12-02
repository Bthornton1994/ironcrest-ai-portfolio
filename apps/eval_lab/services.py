"""Simulated Ironcrest back-office services (100% synthetic) with fault injection."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from contracts.models import ClubId, FaultSpec, MaintenanceIncident, Principal
from policy_guard import (
    CircuitBreaker,
    DeadLetterQueue,
    IdempotencyClaim,
    IdempotencyPendingError,
    IdempotencyStore,
    RateLimitError,
    SimClock,
    SqliteIdempotencyStore,
    TransientError,
    UpstreamTimeout,
)

WORK_ORDER_LATENCY_MS = 60.0
REQUIRED_INCIDENT_FIELDS = ("asset_id", "severity", "summary")


class ClubScopeError(PermissionError):
    """The principal is not allowed to touch records of this club."""

    def __init__(self, principal: Principal, club_id: str):
        super().__init__(f"{principal.role}@{principal.club_id} may not access club '{club_id}'")
        self.club_id = club_id


class AssetScopeError(ClubScopeError):
    """The asset is unknown, or is not owned by the club the request names.

    One error for both, without the real owner, so it does not reveal which assets other
    clubs have.
    """

    def __init__(self, principal: Principal, club_id: str):
        super().__init__(principal, club_id)
        self.args = (f"asset is not registered to club '{club_id}'",)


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
            key = f"{record.club_id}:{record.idempotency_key}"  # one club cannot suppress another's
            if key in self._seen:
                dup += 1
                continue
            self._seen.put(key, record.incident_id)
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
        never against a club the caller supplies. Callers facing a user must answer both the
        same way; otherwise the difference reveals which incidents other clubs have.
        """
        record = self.incidents.get(incident_id)
        if record is not None:
            require_club_scope(principal, record.club_id)
        return record


FINGERPRINT_FIELDS = ("club_id", "asset_id", "priority", "summary")


def request_fingerprint(payload: Mapping[str, object]) -> str:
    """Canonical SHA-256 of the fields that make two work-order requests the same request."""
    blob = json.dumps({f: payload[f] for f in FINGERPRINT_FIELDS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass
class WorkOrderService:
    """Simulated work-order API: scoped by club and asset ownership, idempotent by key.

    ``asset_clubs`` is the authoritative asset -> owning club registry (from
    ``world.assets``); the club a payload names is only a claim checked against it. Keys are
    scoped to that validated owning club, so corporate compliance and the club's own staff
    deduplicate against each other and no other club can collide with them. Pass a shared
    ``SqliteIdempotencyStore`` to deduplicate across service instances and restarts.

    A claim is released only by a failure before the write starts. Once it starts, any failure
    leaves the claim pending, because a retry could write twice, and is reported as
    ``IdempotencyPendingError``: the caller must not conclude that nothing was written.

    Pass the circuit breaker to ``create`` rather than wrapping ``create`` in it. The claim is
    looked up first, so an open breaker cannot hide a pending or completed delivery.
    """

    clock: SimClock
    asset_clubs: Mapping[str, ClubId]
    fault: FaultSpec | None = None
    idempotency: IdempotencyStore | SqliteIdempotencyStore = field(default_factory=IdempotencyStore)
    writes: list[dict[str, object]] = field(default_factory=list)
    dlq: DeadLetterQueue = field(default_factory=DeadLetterQueue)
    calls: int = 0
    pending_wait_s: float = 1.0  # real time to wait for a concurrent caller's claim
    # Runs after the record is written and before the claim completes (fault injection).
    on_after_write: Callable[[dict[str, object]], None] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def create(
        self, payload: dict[str, object], *, principal: Principal, breaker: CircuitBreaker | None = None
    ) -> dict[str, object]:
        # One private snapshot: the caller may change its dict while this runs, and the request that
        # was authorized must be the one that is fingerprinted and written.
        payload = copy.deepcopy(payload)
        # Authorization first: refused before any upstream call or idempotency lookup.
        club_id = str(payload["club_id"])
        require_club_scope(principal, club_id)
        if self.asset_clubs.get(str(payload["asset_id"])) != club_id:
            raise AssetScopeError(principal, club_id)

        key = f"{club_id}:{payload['idempotency_key']}"
        claim = self._claim(key, request_fingerprint(payload))
        if claim.status == "done":
            self.clock.advance(WORK_ORDER_LATENCY_MS)
            return {**claim.result, "deduplicated": True}

        write_started = False

        def call_upstream() -> dict[str, object]:
            nonlocal write_started
            self.clock.advance(WORK_ORDER_LATENCY_MS)
            self._reach_upstream()
            write_started = True
            try:
                result = self._write(payload)
                self.idempotency.complete(key, claim.token, result)
            except Exception as exc:
                raise IdempotencyPendingError(
                    "the write started but was not confirmed",
                    counts_as_breaker_failure=isinstance(exc, TransientError),
                ) from exc
            return result

        try:
            return call_upstream() if breaker is None else breaker.call(call_upstream)
        except BaseException:
            # Refused by the breaker or failed on the way: this attempt wrote nothing, so free the key.
            # Once the write has started it may exist, whatever the exception type: keep the claim.
            if not write_started:
                self.idempotency.release(key, claim.token)
            raise

    def _claim(self, key: str, fingerprint: str) -> IdempotencyClaim:
        deadline = time.monotonic() + self.pending_wait_s
        while (claim := self.idempotency.claim(key, fingerprint)).status == "pending":
            if time.monotonic() >= deadline:
                raise IdempotencyPendingError("another delivery of this request is still in progress")
            time.sleep(0.005)
        return claim

    def _reach_upstream(self) -> None:
        """Simulated request phase: the 429s and timeouts raised here never write anything."""
        with self._lock:
            self.calls += 1
            attempt = self.calls
        if self.fault is not None:
            if self.fault.kind == "rate_limit_429" and attempt <= self.fault.repeat:
                raise RateLimitError(retry_after_ms=self.fault.retry_after_ms)
            if self.fault.kind in ("timeout", "circuit_breaker"):
                self.clock.advance(2_000.0)
                raise UpstreamTimeout("work-order API timed out after 2000 ms")

    def _write(self, payload: dict[str, object]) -> dict[str, object]:
        with self._lock:
            record = {"work_order_id": f"WO-{len(self.writes) + 1:04d}", **payload}
            self.writes.append(record)
        if self.on_after_write is not None:
            self.on_after_write(record)
        return {"work_order_id": record["work_order_id"], "deduplicated": False}
