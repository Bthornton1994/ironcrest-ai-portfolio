"""SQLite trace ledger: runs, spans and per-case outcomes.

Spans carry timing, token, cache and cost telemetry only. The ledger fails closed: span
attributes and run metadata are checked against explicit allowlists of keys, scalar
types and bounded string lengths, and anything else (unknown keys, nested blobs,
oversized strings) raises ``ValueError`` before a row is written. Free text such as
model reasoning, prompts or record bodies therefore has no column to land in. The
Postgres parity DDL lives in ``infra/postgres/schema.sql``.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from contracts.models import TraceSpan

# key -> (allowed scalar types, max string length). bool is checked before int because
# bool is a subclass of int in Python.
SPAN_ATTRIBUTE_ALLOWLIST: dict[str, tuple[tuple[type, ...], int]] = {
    "ok": ((bool,), 0),
    "dedup": ((bool,), 0),
    "error_code": ((str,), 40),
    "served_by": ((str,), 16),
    "total_tokens": ((int,), 0),
    "truncated": ((str,), 80),
    "visible_output_tokens": ((int,), 0),
}
RUN_METADATA_ALLOWLIST: dict[str, tuple[tuple[type, ...], int]] = {
    "git_dirty": ((bool,), 0),
    "defects": ((str,), 120),
    "world": ((str,), 64),
}


def _check_flat(kind: str, values: dict[str, object], allow: dict[str, tuple[tuple[type, ...], int]]) -> None:
    if not isinstance(values, dict):
        raise ValueError(f"{kind} must be a flat mapping")
    for key, value in values.items():
        if key not in allow:
            raise ValueError(f"{kind} key not in allowlist: {key!r}")
        types, max_len = allow[key]
        if isinstance(value, bool) and bool not in types:
            raise ValueError(f"{kind} {key!r} must be {[t.__name__ for t in types]}, got bool")
        if not isinstance(value, types):
            raise ValueError(f"{kind} {key!r} must be {[t.__name__ for t in types]}, got {type(value).__name__}")
        if isinstance(value, str) and len(value) > max_len:
            raise ValueError(f"{kind} {key!r} exceeds {max_len} characters")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    tier TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    dataset_sha256 TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    synthetic INTEGER NOT NULL DEFAULT 1 CHECK (synthetic = 1),
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS spans (
    span_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    case_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    start_ms REAL NOT NULL,
    total_latency_ms REAL NOT NULL,
    ttft_ms REAL,
    tokens_per_sec REAL,
    prompt_cache_hit INTEGER,
    cached_tokens INTEGER NOT NULL,
    cache_cost_savings_usd REAL NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    attributes_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outcomes (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    case_id TEXT NOT NULL,
    success INTEGER NOT NULL,
    PRIMARY KEY (run_id, case_id)
);
CREATE INDEX IF NOT EXISTS spans_run_case ON spans(run_id, case_id);
"""


class TraceLedger:
    def __init__(self, path: str | Path = ":memory:"):
        self.path = str(path)
        self._db = sqlite3.connect(self.path)
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "TraceLedger":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start_run(
        self,
        *,
        run_id: str,
        tier: str,
        git_sha: str,
        dataset_version: str,
        dataset_sha256: str,
        config_hash: str,
        metadata: dict[str, object] | None = None,
    ) -> None:
        _check_flat("run metadata", metadata or {}, RUN_METADATA_ALLOWLIST)
        self._db.execute(
            "INSERT INTO runs (run_id, tier, git_sha, dataset_version, dataset_sha256, config_hash,"
            " metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                tier,
                git_sha,
                dataset_version,
                dataset_sha256,
                config_hash,
                json.dumps(metadata or {}, sort_keys=True),
            ),
        )
        self._db.commit()

    def record_span(self, span: TraceSpan) -> None:
        _check_flat("span attribute", dict(span.attributes), SPAN_ATTRIBUTE_ALLOWLIST)
        self._db.execute(
            "INSERT INTO spans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                span.span_id,
                span.run_id,
                span.case_id,
                span.name,
                span.kind,
                span.start_ms,
                span.total_latency_ms,
                span.ttft_ms,
                span.tokens_per_sec,
                None if span.prompt_cache_hit is None else int(span.prompt_cache_hit),
                span.cached_tokens,
                span.cache_cost_savings_usd,
                span.input_tokens,
                span.output_tokens,
                span.cost_usd,
                json.dumps(span.attributes, sort_keys=True),
            ),
        )

    def record_spans(self, spans: list[TraceSpan]) -> None:
        for span in spans:
            self.record_span(span)
        self._db.commit()

    def record_outcome(self, run_id: str, case_id: str, success: bool) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO outcomes VALUES (?, ?, ?)", (run_id, case_id, int(success))
        )
        self._db.commit()

    def total_cost_usd(self, run_id: str) -> float:
        (value,) = self._db.execute(
            "SELECT COALESCE(SUM(cost_usd), 0) FROM spans WHERE run_id = ?", (run_id,)
        ).fetchone()
        return float(value)

    def successes(self, run_id: str) -> int:
        (value,) = self._db.execute(
            "SELECT COALESCE(SUM(success), 0) FROM outcomes WHERE run_id = ?", (run_id,)
        ).fetchone()
        return int(value)

    def cost_per_successful_outcome_usd(self, run_id: str) -> float | None:
        wins = self.successes(run_id)
        return None if wins == 0 else self.total_cost_usd(run_id) / wins

    def span_count(self, run_id: str | None = None) -> int:
        if run_id is None:
            (n,) = self._db.execute("SELECT COUNT(*) FROM spans").fetchone()
        else:
            (n,) = self._db.execute("SELECT COUNT(*) FROM spans WHERE run_id = ?", (run_id,)).fetchone()
        return int(n)

    def runs(self) -> list[dict[str, object]]:
        cur = self._db.execute("SELECT * FROM runs ORDER BY run_id")
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def attribute_keys(self) -> set[str]:
        keys: set[str] = set()
        for (blob,) in self._db.execute("SELECT attributes_json FROM spans"):
            keys.update(json.loads(blob))
        return keys
