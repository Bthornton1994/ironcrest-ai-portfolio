"""SQLite trace ledger: runs, spans and per-case outcomes.

Spans carry timing, token, cache and cost telemetry only. Attributes whose keys look
like hidden reasoning (chain-of-thought, thinking, scratchpad) are rejected, so model
reasoning content can never be persisted here. The Postgres parity DDL lives in
``infra/postgres/schema.sql``.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from contracts.models import TraceSpan

FORBIDDEN_ATTRIBUTE_KEYS = frozenset(
    {"chain_of_thought", "cot", "reasoning", "reasoning_text", "thinking", "scratchpad"}
)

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
        bad = FORBIDDEN_ATTRIBUTE_KEYS.intersection(k.lower() for k in span.attributes)
        if bad:
            raise ValueError(f"span attributes may not carry hidden reasoning: {sorted(bad)}")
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
