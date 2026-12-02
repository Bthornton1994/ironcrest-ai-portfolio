"""SQLite trace ledger: runs, spans and per-case outcomes.

Spans carry timing, token, cache and cost telemetry only. The ledger fails closed on keys
and on values: every string it stores must be a member of a fixed set (tiers, span names,
error codes, section names, defect names) or fully match an id, version or hash format,
and every number must be finite and inside the bounds in ``contracts.models``. Anything else
raises ``ValueError`` before a row is written, without repeating the rejected value. SQLite
enforces foreign keys, so a span or outcome cannot name a run that was never started.

Limits: this constrains telemetry to bounded structured metrics. It checks format and range,
not meaning, so it cannot tell a real hash from 64 other hex characters, or a real latency
from digits that encode something else. It runs in this module, so code that writes to the
database file directly bypasses it. The Postgres parity DDL lives in
``infra/postgres/schema.sql``.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import get_args

from pydantic import ValidationError

from contracts.models import SPAN_ATTRIBUTE_MAX, Tier, ToolErrorCode, TraceSpan

Check = Callable[[str], bool]

TIERS = frozenset(get_args(Tier))
ERROR_CODES = frozenset(get_args(ToolErrorCode))
# The next three mirror names owned by other modules; tests fail if they drift apart.
CONTEXT_SECTIONS = frozenset({"system", "tool_schemas", "user_input", "retrieved_chunks"})
SEEDED_DEFECTS = frozenset(
    {
        "disable_acl",
        "citation_hallucination",
        "disable_idempotency",
        "injection_compliance",
        "corrupt_answer_substance",
        "uncalibrated_judge",
        "always_frontier_routing",
    }
)
SPAN_NAMES = frozenset(
    {
        "router.select_tier",
        "context.assemble",
        "llm.generate.cheap",
        "llm.generate.mid",
        "llm.generate.frontier",
        "tool.search_sops",
        "tool.get_incident",
        "tool.create_work_order",
        "tool.escalate_incident",
        "tool.export_vendor_rate_card",
        "tool.send_external_email",
    }
)


def _one_of(allowed: frozenset[str]) -> Check:
    return lambda value: value in allowed


def _csv_of(allowed: frozenset[str]) -> Check:
    """Empty, or a comma-separated list of distinct allowed names with no whitespace."""

    def check(value: str) -> bool:
        parts = value.split(",") if value else []
        return len(parts) == len(set(parts)) and allowed.issuperset(parts)

    return check


def _matches(pattern: str) -> Check:
    compiled = re.compile(pattern)
    return lambda value: compiled.fullmatch(value) is not None


_RUN_ID = r"(?:cheap|mid|frontier|routed)-[0-9a-f]{12}"
_CASE_ID = r"[A-Z][0-9]{2}"
_SHA256 = _matches(r"[0-9a-f]{64}")

COLUMN_CHECKS: dict[str, Check] = {
    "run_id": _matches(_RUN_ID),
    "span_id": _matches(rf"{_RUN_ID}:{_CASE_ID}:[0-9]{{2,4}}"),
    "case_id": _matches(_CASE_ID),
    "name": _one_of(SPAN_NAMES),
    "tier": _one_of(TIERS),
    "git_sha": _matches(r"[0-9a-f]{40}|unknown"),
    "dataset_version": _matches(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}"),
    "dataset_sha256": _SHA256,
    "calibration_sha256": _SHA256,
    "config_hash": _SHA256,
}

# key -> the exact scalar type, or the check its string value must pass.
SPAN_ATTRIBUTE_ALLOWLIST: dict[str, type | Check] = {
    "ok": bool,
    "dedup": bool,
    "error_code": _one_of(ERROR_CODES | {""}),
    "served_by": _one_of(TIERS),
    "total_tokens": int,
    "truncated": _csv_of(CONTEXT_SECTIONS),
    "visible_output_tokens": int,
}
RUN_METADATA_ALLOWLIST: dict[str, type | Check] = {
    "git_dirty": bool,
    "defects": _csv_of(SEEDED_DEFECTS),
    "world": _SHA256,
}


def _check_columns(**values: object) -> None:
    for column, value in values.items():
        if type(value) is not str or not COLUMN_CHECKS[column](value):
            raise ValueError(f"{column} is not in the allowed format")


def _check_flat(kind: str, values: object, allow: dict[str, type | Check]) -> None:
    if not isinstance(values, dict):
        raise ValueError(f"{kind} must be a flat mapping")
    for key, value in values.items():
        if key not in allow:
            raise ValueError(f"{kind} key not in allowlist {sorted(allow)}")
        rule = allow[key]
        if isinstance(rule, type):
            if type(value) is not rule:  # exact: bool is a subclass of int
                raise ValueError(f"{kind} {key!r} must be {rule.__name__}, got {type(value).__name__}")
            if rule is int and not 0 <= value <= SPAN_ATTRIBUTE_MAX[key]:  # type: ignore[operator]
                raise ValueError(f"{kind} {key!r} must be between 0 and {SPAN_ATTRIBUTE_MAX[key]}")
        elif type(value) is not str or not rule(value):
            raise ValueError(f"{kind} {key!r} is not an allowed value")


def _check_span(span: TraceSpan) -> None:
    _check_columns(span_id=span.span_id, run_id=span.run_id, case_id=span.case_id, name=span.name)
    if not span.span_id.startswith(f"{span.run_id}:{span.case_id}:"):
        raise ValueError("span_id does not belong to its run_id and case_id")
    _check_flat("span attribute", span.attributes, SPAN_ATTRIBUTE_ALLOWLIST)
    # Re-validate kind and the numeric columns: ``model_construct`` and ``model_copy`` skip
    # validation, and SQLite stores text in a REAL column without complaint.
    try:
        TraceSpan.model_validate({name: getattr(span, name) for name in TraceSpan.model_fields}, strict=True)
    except ValidationError as exc:
        bad = sorted({str(part) for error in exc.errors() for part in error["loc"][:1]})
        raise ValueError(f"span fields have invalid values: {bad}") from None


_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    tier TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    dataset_sha256 TEXT NOT NULL,
    calibration_sha256 TEXT NOT NULL,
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
        self._db.execute("PRAGMA foreign_keys = ON")  # off by default, and per connection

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
        calibration_sha256: str,
        config_hash: str,
        metadata: dict[str, object] | None = None,
    ) -> None:
        _check_columns(
            run_id=run_id,
            tier=tier,
            git_sha=git_sha,
            dataset_version=dataset_version,
            dataset_sha256=dataset_sha256,
            calibration_sha256=calibration_sha256,
            config_hash=config_hash,
        )
        metadata = {} if metadata is None else metadata
        _check_flat("run metadata", metadata, RUN_METADATA_ALLOWLIST)
        self._db.execute(
            "INSERT INTO runs (run_id, tier, git_sha, dataset_version, dataset_sha256,"
            " calibration_sha256, config_hash, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                tier,
                git_sha,
                dataset_version,
                dataset_sha256,
                calibration_sha256,
                config_hash,
                json.dumps(metadata, sort_keys=True),
            ),
        )
        self._db.commit()

    def record_span(self, span: TraceSpan) -> None:
        self.record_spans([span])

    def record_spans(self, spans: list[TraceSpan]) -> None:
        """Record every span, or none if any is rejected."""
        with self._db:
            for span in spans:
                self._insert_span(span)

    def _insert_span(self, span: TraceSpan) -> None:
        _check_span(span)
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

    def record_outcome(self, run_id: str, case_id: str, success: bool) -> None:
        _check_columns(run_id=run_id, case_id=case_id)
        if type(success) is not bool:
            raise ValueError("success must be bool")
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO outcomes VALUES (?, ?, ?)", (run_id, case_id, int(success))
            )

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
