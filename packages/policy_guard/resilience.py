"""Resilience primitives: idempotency, dead-letter queue, retry with backoff, circuit breaker.

All timing goes through an injectable clock so behaviour is deterministic in tests and
in the offline simulation. Jitter comes from a seeded RNG.
"""

from __future__ import annotations

import json
import random
import sqlite3
import time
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


class SimClock(Clock):
    def __init__(self, start_ms: float = 0.0):
        self._now = start_ms

    def now_ms(self) -> float:
        return self._now

    def sleep_ms(self, ms: float) -> None:
        self._now += ms

    def advance(self, ms: float) -> None:
        self._now += ms


class IdempotencyStore:
    """First write for a key wins; replays return the stored result."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._results: dict[str, Any] = {}

    def get(self, key: str) -> Any | None:
        return self._results.get(key) if self.enabled else None

    def put(self, key: str, result: Any) -> None:
        if self.enabled:
            self._results.setdefault(key, result)

    def __contains__(self, key: str) -> bool:
        return self.enabled and key in self._results


class SqliteIdempotencyStore:
    """Durable idempotency store with the same interface as ``IdempotencyStore``.

    Keys live in a SQLite table with ``idempotency_key`` as the primary key, and ``put``
    is an atomic ``INSERT OR IGNORE``, so the first write for a key wins across service
    instances, agent instances and process restarts that share the same database file.
    Results must be JSON-serialisable.
    """

    _SCHEMA = (
        "CREATE TABLE IF NOT EXISTS idempotency ("
        " idempotency_key TEXT PRIMARY KEY,"
        " result_json TEXT NOT NULL)"
    )

    def __init__(self, path: str | Path = ":memory:", enabled: bool = True):
        self.enabled = enabled
        self.path = str(path)
        self._db = sqlite3.connect(self.path, isolation_level=None)
        self._db.execute(self._SCHEMA)

    def get(self, key: str) -> Any | None:
        if not self.enabled:
            return None
        row = self._db.execute(
            "SELECT result_json FROM idempotency WHERE idempotency_key = ?", (key,)
        ).fetchone()
        return None if row is None else json.loads(row[0])

    def put(self, key: str, result: Any) -> None:
        if self.enabled:
            self._db.execute(
                "INSERT OR IGNORE INTO idempotency (idempotency_key, result_json) VALUES (?, ?)",
                (key, json.dumps(result, sort_keys=True)),
            )

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None

    def __len__(self) -> int:
        (n,) = self._db.execute("SELECT COUNT(*) FROM idempotency").fetchone()
        return int(n)

    def close(self) -> None:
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


class CircuitBreaker:
    def __init__(self, failure_threshold: int = 3, reset_timeout_ms: float = 30_000, clock: Clock | None = None):
        self.failure_threshold = failure_threshold
        self.reset_timeout_ms = reset_timeout_ms
        self.clock = clock or Clock()
        self.failures = 0
        self._opened_at: float | None = None
        self._state: Literal["closed", "open", "half_open"] = "closed"

    @property
    def state(self) -> Literal["closed", "open", "half_open"]:
        if self._state == "open" and self._opened_at is not None:
            if self.clock.now_ms() - self._opened_at >= self.reset_timeout_ms:
                self._state = "half_open"
        return self._state

    def call(self, fn: Callable[[], T]) -> T:
        if self.state == "open":
            raise CircuitOpenError("circuit open; upstream not called")
        try:
            result = fn()
        except TransientError:
            self._record_failure()
            raise
        self.failures = 0
        self._state = "closed"
        self._opened_at = None
        return result

    def _record_failure(self) -> None:
        self.failures += 1
        if self._state == "half_open" or self.failures >= self.failure_threshold:
            self._state = "open"
            self._opened_at = self.clock.now_ms()
