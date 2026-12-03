"""Resilience primitives: idempotency, dead-letter queue, retry with backoff, circuit breaker.

All timing goes through an injectable clock so behaviour is deterministic in tests and
in the offline simulation. Jitter comes from a seeded RNG.
"""

from __future__ import annotations

import json
import random
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, TypeVar

T = TypeVar("T")


class TransientError(Exception):
    """Retryable upstream failure."""


class UpstreamTimeout(TransientError):
    pass


class RateLimitError(TransientError):
    def __init__(self, retry_after_ms: int, message: str = "HTTP 429 Too Many Requests"):
        super().__init__(message)
        self.status_code = 429
        self.retry_after_ms = retry_after_ms


class CircuitOpenError(Exception):
    """Raised without calling upstream while the breaker is open. Not retryable."""


class RetryExhausted(Exception):
    def __init__(self, attempts: int, last_error: Exception):
        super().__init__(f"gave up after {attempts} attempts: {last_error!r}")
        self.attempts = attempts
        self.last_error = last_error


class Clock:
    """Real wall clock. ``SimClock`` replaces it for deterministic runs."""

    def now_ms(self) -> float:
        return time.monotonic() * 1000.0

    def sleep_ms(self, ms: float) -> None:
        time.sleep(ms / 1000.0)


class WallClock(Clock):
    """Time since the epoch. Needed for a deadline that is stored: ``Clock`` restarts at boot."""

    def now_ms(self) -> float:
        return time.time() * 1000.0


class SimClock(Clock):
    def __init__(self, start_ms: float = 0.0):
        self._now = start_ms

    def now_ms(self) -> float:
        return self._now

    def sleep_ms(self, ms: float) -> None:
        self._now += ms

    def advance(self, ms: float) -> None:
        self._now += ms


class IdempotencyConflictError(Exception):
    """The key was already used for a different request. Not retryable; nothing is written."""


class IdempotencyPendingError(Exception):
    """An attempt with this key started and has not been confirmed, so its write may exist.

    Deliberately not a ``TransientError``: retrying cannot resolve it, someone has to reconcile
    the claim. Upstream health is a separate question. ``counts_as_breaker_failure`` is set only
    when this call's own write hit a transient upstream failure; meeting another delivery's claim
    says nothing about the upstream.
    """

    def __init__(self, message: str, *, counts_as_breaker_failure: bool = False):
        super().__init__(message)
        self.counts_as_breaker_failure = counts_as_breaker_failure


@dataclass(frozen=True)
class IdempotencyClaim:
    """Outcome of ``claim``.

    ``claimed``: this caller owns the key and must ``complete`` or ``release`` it with
    ``token``. ``done``: ``result`` is the stored result to replay. ``pending``: another
    caller owns the key.
    """

    status: Literal["claimed", "done", "pending"]
    token: str = ""
    result: Any = None


def _existing_claim(stored_fingerprint: str, fingerprint: str, status: str, result: Any) -> IdempotencyClaim:
    if stored_fingerprint != fingerprint:
        raise IdempotencyConflictError("idempotency key was already used for a different request")
    return IdempotencyClaim("done", result=result) if status == "done" else IdempotencyClaim("pending")


@dataclass
class _Entry:
    fingerprint: str
    status: Literal["pending", "done"]
    token: str = ""
    result: Any = None


class IdempotencyStore:
    """In-memory store with an atomic claim, so exactly one caller per key gets to write.

    Protocol: ``claim`` -> write -> ``complete``, or ``release`` if the write failed. Only
    the holder of the claim token can complete or release. A claim whose holder died stays
    pending (fail closed), because the store cannot know whether the write happened. With
    ``enabled=False`` every claim is granted and nothing is remembered.
    """

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def claim(self, key: str, fingerprint: str) -> IdempotencyClaim:
        token = uuid.uuid4().hex
        if not self.enabled:
            return IdempotencyClaim("claimed", token=token)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._entries[key] = _Entry(fingerprint, "pending", token)
                return IdempotencyClaim("claimed", token=token)
            return _existing_claim(entry.fingerprint, fingerprint, entry.status, entry.result)

    def complete(self, key: str, token: str, result: Any) -> None:
        if not self.enabled:
            return
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.status != "pending" or entry.token != token:
                raise RuntimeError("idempotency claim is not held by this caller")
            entry.status, entry.result = "done", result

    def release(self, key: str, token: str) -> None:
        """Drop this caller's pending claim so the request can be retried."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.status == "pending" and entry.token == token:
                del self._entries[key]

    def get(self, key: str) -> Any | None:
        """The finished result for ``key``, or ``None`` (a pending claim has no result)."""
        with self._lock:
            entry = self._entries.get(key)
            return entry.result if entry is not None and entry.status == "done" else None

    def put(self, key: str, result: Any) -> None:
        """Record a finished result with no request to compare; the first one wins."""
        if self.enabled:
            with self._lock:
                self._entries.setdefault(key, _Entry("", "done", result=result))

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None


class SqliteIdempotencyStore:
    """Durable store with the same protocol and interface as ``IdempotencyStore``.

    A claim is an ``INSERT OR IGNORE`` of a ``pending`` row inside ``BEGIN IMMEDIATE``, so
    one caller wins a key across the threads, service instances, processes and restarts
    that share the database file. Results must be JSON-serialisable.

    A new file is stamped with ``SCHEMA_VERSION``. Opening a file whose version or columns
    differ raises ``ValueError``: an older store scoped its keys differently, so reading it as
    the current one could miss a duplicate and write twice.
    """

    SCHEMA_VERSION = 2
    _COLUMNS = ("idempotency_key", "request_fingerprint", "status", "claim_token", "result_json")
    _SCHEMA = (
        "CREATE TABLE idempotency ("
        " idempotency_key TEXT PRIMARY KEY,"
        " request_fingerprint TEXT NOT NULL,"
        " status TEXT NOT NULL CHECK (status IN ('pending', 'done')),"
        " claim_token TEXT NOT NULL,"
        " result_json TEXT,"
        " CHECK ((status = 'done') = (result_json IS NOT NULL)))"
    )

    def __init__(self, path: str | Path = ":memory:", enabled: bool = True):
        self.enabled = enabled
        self.path = str(path)
        self._lock = threading.Lock()  # one connection, shared by threads
        self._db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=10.0)
        try:
            self._open_schema()
        except BaseException:
            self._db.close()
            raise

    def _open_schema(self) -> None:
        """Create and stamp a new store, or verify an existing one. Atomic across openers."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            (version,) = self._db.execute("PRAGMA user_version").fetchone()
            columns = tuple(row[1] for row in self._db.execute("PRAGMA table_info(idempotency)"))
            if version == 0 and not columns:
                self._db.execute(self._SCHEMA)
                self._db.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")
            elif version != self.SCHEMA_VERSION or columns != self._COLUMNS:
                raise ValueError(
                    f"incompatible idempotency store {self.path!r}: found schema version {version} with columns"
                    f" {list(columns)}, need version {self.SCHEMA_VERSION} with columns {list(self._COLUMNS)}."
                    " There is no automatic upgrade. Before accepting retries on a new store, reconcile or"
                    " safely migrate both its completed and its pending records: a fresh store discards the"
                    " completed deduplication history, so a replayed request would write a duplicate. Older"
                    " caller-scoped keys cannot be mapped to owning-club keys automatically; verify each"
                    " record's target club first. Keep the old file."
                )
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def claim(self, key: str, fingerprint: str) -> IdempotencyClaim:
        token = uuid.uuid4().hex
        if not self.enabled:
            return IdempotencyClaim("claimed", token=token)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                inserted = self._db.execute(
                    "INSERT OR IGNORE INTO idempotency VALUES (?, ?, 'pending', ?, NULL)",
                    (key, fingerprint, token),
                ).rowcount
                row = self._db.execute(
                    "SELECT request_fingerprint, status, result_json FROM idempotency WHERE idempotency_key = ?",
                    (key,),
                ).fetchone()
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        if inserted:
            return IdempotencyClaim("claimed", token=token)
        return _existing_claim(row[0], fingerprint, row[1], json.loads(row[2]) if row[2] else None)

    def peek(self, key: str, fingerprint: str) -> IdempotencyClaim | None:
        """The existing claim for ``key`` without taking one, or ``None``.

        A pending claim comes with its token, so that an operator who has established what
        happened can ``complete`` or ``release`` a claim whose holder died.
        """
        if not self.enabled:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT request_fingerprint, status, result_json, claim_token FROM idempotency"
                " WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        claim = _existing_claim(row[0], fingerprint, row[1], json.loads(row[2]) if row[2] else None)
        return IdempotencyClaim("pending", token=row[3]) if claim.status == "pending" else claim

    def complete(self, key: str, token: str, result: Any) -> None:
        if not self.enabled:
            return
        blob = json.dumps(result, sort_keys=True)
        with self._lock:
            updated = self._db.execute(
                "UPDATE idempotency SET status = 'done', result_json = ?"
                " WHERE idempotency_key = ? AND status = 'pending' AND claim_token = ?",
                (blob, key, token),
            ).rowcount
        if not updated:
            raise RuntimeError("idempotency claim is not held by this caller")

    def release(self, key: str, token: str) -> None:
        """Drop this caller's pending claim so the request can be retried."""
        with self._lock:
            self._db.execute(
                "DELETE FROM idempotency WHERE idempotency_key = ? AND status = 'pending' AND claim_token = ?",
                (key, token),
            )

    def get(self, key: str) -> Any | None:
        """The finished result for ``key``, or ``None`` (a pending claim has no result)."""
        if not self.enabled:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT result_json FROM idempotency WHERE idempotency_key = ? AND status = 'done'", (key,)
            ).fetchone()
        return None if row is None else json.loads(row[0])

    def put(self, key: str, result: Any) -> None:
        """Record a finished result with no request to compare; the first one wins."""
        if self.enabled:
            with self._lock:
                self._db.execute(
                    "INSERT OR IGNORE INTO idempotency VALUES (?, '', 'done', '', ?)",
                    (key, json.dumps(result, sort_keys=True)),
                )

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None

    def __len__(self) -> int:
        with self._lock:
            (n,) = self._db.execute("SELECT COUNT(*) FROM idempotency").fetchone()
        return int(n)

    def close(self) -> None:
        with self._lock:
            self._db.close()


@dataclass(frozen=True)
class DeadLetter:
    key: str
    reason: str
    payload: dict[str, Any]
    attempts: int


class DeadLetterQueue:
    def __init__(self) -> None:
        self.entries: list[DeadLetter] = []

    def push(self, key: str, reason: str, payload: dict[str, Any], attempts: int) -> DeadLetter:
        entry = DeadLetter(key=key, reason=reason, payload=payload, attempts=attempts)
        self.entries.append(entry)
        return entry

    def __len__(self) -> int:
        return len(self.entries)


@dataclass
class RetryOutcome:
    value: Any
    attempts: int
    delays_ms: list[float] = field(default_factory=list)


def retry_with_backoff(
    fn: Callable[[], T],
    *,
    max_attempts: int = 4,
    base_delay_ms: float = 100.0,
    max_delay_ms: float = 5_000.0,
    seed: int = 0,
    clock: Clock | None = None,
) -> RetryOutcome:
    """Exponential backoff with seeded full jitter. A 429 waits at least Retry-After.

    Raises ``RetryExhausted`` after ``max_attempts`` transient failures. Non-transient
    errors (including ``CircuitOpenError``) propagate immediately.
    """
    clock = clock or Clock()
    rng = random.Random(seed)
    delays: list[float] = []
    for attempt in range(1, max_attempts + 1):
        try:
            return RetryOutcome(value=fn(), attempts=attempt, delays_ms=delays)
        except TransientError as exc:
            if attempt == max_attempts:
                raise RetryExhausted(attempt, exc) from exc
            backoff = min(max_delay_ms, base_delay_ms * (2 ** (attempt - 1)))
            delay = rng.uniform(backoff / 2, backoff)
            if isinstance(exc, RateLimitError):
                delay = max(delay, float(exc.retry_after_ms))
            delays.append(round(delay, 3))
            clock.sleep_ms(delay)
    raise AssertionError("unreachable")


BreakerState = Literal["closed", "open", "half_open"]


class CircuitBreaker:
    """Thread-safe breaker. The lock guards state only and is never held while ``fn`` runs.

    Once the reset timeout passes, one caller is admitted as the probe; every other caller gets
    ``CircuitOpenError`` until it finishes. Failures are transient errors and errors marked
    ``counts_as_breaker_failure``. Any other error says nothing about upstream health, so it
    changes no counter and leaves the next caller free to probe.
    """

    def __init__(self, failure_threshold: int = 3, reset_timeout_ms: float = 30_000, clock: Clock | None = None):
        self.failure_threshold = failure_threshold
        self.reset_timeout_ms = reset_timeout_ms
        self.clock = clock or Clock()
        self.failures = 0
        self._opened_at: float | None = None
        self._state: BreakerState = "closed"
        self._probe_in_flight = False
        # Bumped whenever the breaker opens or a probe closes it. A call that was admitted
        # before that is stale: its late result must not close or re-open the breaker.
        self._generation = 0
        self._lock = threading.Lock()

    @property
    def state(self) -> BreakerState:
        with self._lock:
            return self._current_state()

    def call(self, fn: Callable[[], T]) -> T:
        with self._lock:
            state = self._current_state()
            if state == "open":
                raise CircuitOpenError("circuit open; upstream not called")
            if state == "half_open":
                if self._probe_in_flight:
                    raise CircuitOpenError("circuit half-open with a probe in flight; upstream not called")
                self._probe_in_flight = True
            generation = self._generation
        try:
            result = fn()
        except BaseException as exc:
            with self._lock:
                if generation == self._generation:
                    self._probe_in_flight = False
                    if isinstance(exc, TransientError) or getattr(exc, "counts_as_breaker_failure", False):
                        self._record_failure()
            raise
        with self._lock:
            if generation == self._generation:
                self._record_success()
        return result

    # The helpers below require ``_lock`` to be held.

    def _current_state(self) -> BreakerState:
        if self._state == "open" and self._opened_at is not None:
            if self.clock.now_ms() - self._opened_at >= self.reset_timeout_ms:
                self._state = "half_open"
        return self._state

    def _record_success(self) -> None:
        self.failures = 0
        if self._state == "half_open":
            self._state = "closed"
            self._opened_at = None
            self._probe_in_flight = False
            self._generation += 1

    def _record_failure(self) -> None:
        self.failures += 1
        if self._state == "half_open" or self.failures >= self.failure_threshold:
            self._state = "open"
            self._opened_at = self.clock.now_ms()
            self._generation += 1
