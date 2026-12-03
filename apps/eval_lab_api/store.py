"""Contained, read-only access to the artifacts that ``eval-lab`` writes."""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pydantic import ConfigDict, ValidationError

from contracts.models import EvalCaseResult, Strict, Tier, TraceSpan
from eval_lab.runner import LEDGER_FILE
from eval_lab_api.models import Baseline, GateProof, GateProofRow, Provenance, Run, RunOutcome, Runs, RunSpans

BASELINE_RESULTS = Path("e1-baseline", "results.json")
BASELINE_LEDGER = Path("e1-baseline", LEDGER_FILE)
GATE_PROOF = Path("e1-gate-proof", "gate_proof.json")
RUNS_DIR = "api-runs"


class ApiError(Exception):
    """An error whose code and message are safe to return to the caller."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class StoredResults(Baseline):
    model_config = ConfigDict(extra="ignore")

    case_results: dict[Tier, tuple[EvalCaseResult, ...]]

    def baseline(self) -> Baseline:
        return Baseline(**{name: getattr(self, name) for name in Baseline.model_fields})


class _StoredProvenance(Provenance):
    model_config = ConfigDict(extra="ignore")


class _StoredProof(Strict):
    proven: bool
    provenance: _StoredProvenance
    rows: tuple[GateProofRow, ...]
    synthetic: bool


class ArtifactStore:
    def __init__(self, artifacts_dir: Path):
        self.root = artifacts_dir.resolve()

    def _file(self, relative: Path, label: str) -> Path:
        """The real path of a known artifact; a link that leads out of the root counts as missing."""
        try:
            path = (self.root / relative).resolve(strict=True)
            if path.is_relative_to(self.root) and path.is_file():
                return path
        except (OSError, RuntimeError):
            pass
        raise ApiError(503, f"{label}_unavailable", f"The {label.replace('_', ' ')} has not been generated.")

    def _read(self, relative: Path, label: str) -> bytes:
        path = self._file(relative, label)
        try:
            return path.read_bytes()
        except OSError:
            raise ApiError(503, f"{label}_unavailable", f"The {label.replace('_', ' ')} cannot be read.") from None

    def results(self) -> StoredResults:
        blob = self._read(BASELINE_RESULTS, "baseline")
        try:
            return StoredResults.model_validate_json(blob)
        except ValidationError:
            raise ApiError(503, "baseline_invalid", "The baseline is not in the expected format.") from None

    def gate_proof(self) -> GateProof:
        blob = self._read(GATE_PROOF, "gate_proof")
        try:
            stored = _StoredProof.model_validate_json(blob)
            return GateProof(
                synthetic=stored.synthetic,  # type: ignore[arg-type]
                proven=stored.proven,
                provenance=Provenance(**{n: getattr(stored.provenance, n) for n in Provenance.model_fields}),
                rows=stored.rows,
            )
        except ValidationError:
            raise ApiError(503, "gate_proof_invalid", "The gate proof is not in the expected format.") from None

    # ------------------------------------------------------------------ ledger

    @contextmanager
    def ledger(self) -> Iterator[sqlite3.Connection]:
        """A connection that cannot write: the file is opened read-only and so is the session."""
        path = self._file(BASELINE_LEDGER, "ledger")
        db = None
        try:
            db = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
            db.execute("PRAGMA query_only = ON")
            db.row_factory = sqlite3.Row
            yield db
        except (sqlite3.Error, ValueError):  # ValueError covers bad JSON and pydantic validation
            raise ApiError(503, "ledger_invalid", "The trace ledger cannot be read.") from None
        finally:
            if db is not None:
                db.close()

    def runs(self) -> Runs:
        with self.ledger() as db:
            rows = db.execute(
                "SELECT r.*,"
                " (SELECT COUNT(*) FROM spans s WHERE s.run_id = r.run_id) AS span_count,"
                " (SELECT COALESCE(SUM(cost_usd), 0) FROM spans s WHERE s.run_id = r.run_id) AS total_cost_usd,"
                " (SELECT COUNT(*) FROM outcomes o WHERE o.run_id = r.run_id) AS outcome_count,"
                " (SELECT COALESCE(SUM(success), 0) FROM outcomes o WHERE o.run_id = r.run_id) AS success_count"
                " FROM runs r ORDER BY r.run_id"
            ).fetchall()
            runs = []
            for row in rows:
                values = dict(row)
                values["synthetic"] = values["synthetic"] == 1
                values["metadata"] = json.loads(values.pop("metadata_json"))
                wins = values["success_count"]
                cost_per_success = values["total_cost_usd"] / wins if wins else None
                runs.append(Run(**values, cost_per_successful_outcome_usd=cost_per_success))
            return Runs(runs=tuple(runs))

    def spans(self, run_id: str, case_id: str | None, limit: int, offset: int) -> RunSpans:
        with self.ledger() as db:
            if db.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone() is None:
                raise ApiError(404, "run_not_found", "That run is not in the ledger.")
            where, args = "run_id = ?", [run_id]
            if case_id is not None:
                where, args = "run_id = ? AND case_id = ?", [run_id, case_id]
            (total,) = db.execute(f"SELECT COUNT(*) FROM spans WHERE {where}", args).fetchone()
            spans = db.execute(
                f"SELECT * FROM spans WHERE {where} ORDER BY case_id, start_ms, span_id LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
            outcomes = db.execute(f"SELECT * FROM outcomes WHERE {where} ORDER BY case_id", args).fetchall()
            return RunSpans(
                run_id=run_id,
                total_spans=total,
                limit=limit,
                offset=offset,
                spans=tuple(_span(dict(row)) for row in spans),
                outcomes=tuple(RunOutcome(**dict(row)) for row in outcomes),
            )

    # -------------------------------------------------------------------- runs

    def new_run_dir(self) -> Path:
        """A fresh directory directly under ``<root>/api-runs``; neither may be a link elsewhere.

        The checks and the later writes go by path, so they do not stop someone who can already write to
        the artifacts directory from swapping it in between. That person could edit the baseline directly.
        """
        parent = self.root / RUNS_DIR
        try:
            parent.mkdir(parents=True, exist_ok=True)
            if parent.resolve(strict=True) != parent:
                raise OSError("api-runs is a link")
            path = parent / f"run-{secrets.token_hex(8)}"
            path.mkdir()
            if path.resolve(strict=True) != path:
                raise OSError("the run directory is not where it was created")
            return path
        except OSError:
            raise ApiError(503, "storage_unavailable", "The run directory cannot be created.") from None


def _span(values: dict[str, object]) -> TraceSpan:
    attributes = json.loads(str(values.pop("attributes_json")))
    return TraceSpan.model_validate({**values, "attributes": attributes})
