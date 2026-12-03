"""Contained, read-only access to the artifacts that ``eval-lab`` writes."""

from __future__ import annotations

import ctypes
import json
import os
import secrets
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from pydantic import ConfigDict, ValidationError

from contracts.models import EvalCaseResult, Strict, Tier, TraceSpan
from eval_lab.runner import LEDGER_FILE
from eval_lab_api.models import Baseline, GateProof, GateProofRow, Provenance, Run, RunOutcome, Runs, RunSpans

if sys.platform == "win32":
    from ctypes import wintypes

BASELINE_RESULTS = Path("e1-baseline", "results.json")
BASELINE_LEDGER = Path("e1-baseline", LEDGER_FILE)
GATE_PROOF = Path("e1-gate-proof", "gate_proof.json")
RUNS_DIR = "api-runs"
MAX_RUNS = 20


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
    def __init__(self, artifacts_dir: Path, max_runs: int = MAX_RUNS):
        self.root, self.max_runs = artifacts_dir.resolve(), max_runs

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

    @contextmanager
    def open_run_dir(self) -> Iterator[Path]:
        """A fresh directory directly under ``<root>/api-runs``, pinned in place until the block ends.

        The caller writes by path, so the directories on that path are held open and cannot be swapped for
        links meanwhile. ADR-012 says what this does and does not stop on each platform.
        """
        with ExitStack() as pins:
            try:
                path = self._new_run_dir(pins)
            except OSError:
                raise ApiError(503, "storage_unavailable", "The run directory cannot be created.") from None
            yield path

    def _new_run_dir(self, pins: ExitStack) -> Path:
        name = f"run-{secrets.token_hex(8)}"
        if not self.root.exists():
            os.mkdir(self.root, 0o755)
        root = _pin(self.root, pins)
        _occupy(self.root, f".{name}.pin", pins)
        parent = self.root / RUNS_DIR
        _make_dir(parent, root, exist_ok=True)
        runs = _pin(parent, pins, root)
        if len(os.listdir(parent)) >= self.max_runs:
            raise ApiError(
                503, "storage_quota_exceeded", "The maximum number of stored API evaluation runs has been reached."
            )
        _occupy(parent, f".{name}.pin", pins)
        path = parent / name
        _make_dir(path, runs)
        _pin(path, pins, runs)
        _occupy(path, ".pin", pins)
        return path


if sys.platform == "win32":
    _LIST, _DELETE, _READ_ATTRIBUTES = 0x1, 0x10000, 0x80
    _SHARE_READ, _SHARE_WRITE = 0x1, 0x2
    _CREATE_NEW, _OPEN_EXISTING = 1, 3
    _BACKUP_SEMANTICS, _OPEN_REPARSE_POINT, _DELETE_ON_CLOSE = 0x02000000, 0x00200000, 0x04000000
    _DIRECTORY, _REPARSE_POINT = 0x10, 0x400
    _INVALID_HANDLE = wintypes.HANDLE(-1).value

    class _FileInformation(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("_rest", wintypes.DWORD * 12)]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )  # fmt: skip
    _kernel32.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.POINTER(_FileInformation))
    _kernel32.GetFinalPathNameByHandleW.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)

    def _open(path: Path, pins: ExitStack, access: int, disposition: int, flags: int) -> int:
        """Open ``path`` itself, not what it links to, and check that it really is at that path.

        Without FILE_SHARE_DELETE, Windows refuses to rename or delete it while the handle is open. That
        needs list or delete access too: a handle for attributes alone blocks nothing.
        """
        handle = _kernel32.CreateFileW(
            str(path), access, _SHARE_READ | _SHARE_WRITE, None, disposition, flags | _OPEN_REPARSE_POINT, None
        )
        if handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        pins.callback(_kernel32.CloseHandle, handle)
        buffer = ctypes.create_unicode_buffer(32768)
        if not _kernel32.GetFinalPathNameByHandleW(handle, buffer, len(buffer), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if _plain(buffer.value) != _plain(str(path)):
            raise OSError("the path leads somewhere else")
        return handle

    def _plain(path: str) -> str:
        if path.startswith("\\\\?\\UNC\\"):
            path = "\\\\" + path[8:]
        return os.path.normcase(path.removeprefix("\\\\?\\"))

    def _pin(path: Path, pins: ExitStack, parent: int | None = None) -> int:
        """Hold a real directory open so that it cannot be renamed, deleted or replaced."""
        handle = _open(path, pins, _LIST | _READ_ATTRIBUTES, _OPEN_EXISTING, _BACKUP_SEMANTICS)
        info = _FileInformation()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if info.attributes & (_DIRECTORY | _REPARSE_POINT) != _DIRECTORY:
            raise OSError("not a real directory")
        return handle

    def _occupy(directory: Path, name: str, pins: ExitStack) -> None:
        """Keep a pinned directory from being empty, because an empty one can be made a junction in place.

        Windows deletes the file when its handle closes, also if this process dies or the check in ``_open`` fails.
        """
        _open(directory / name, pins, _DELETE | _READ_ATTRIBUTES, _CREATE_NEW, _DELETE_ON_CLOSE)

    def _make_dir(path: Path, parent: int, exist_ok: bool = False) -> None:
        try:
            os.mkdir(path)
        except FileExistsError:
            if not exist_ok:
                raise

else:

    def _pin(path: Path, pins: ExitStack, parent: int | None = None) -> int:
        """Hold a real directory open, and refuse one that another user could change."""
        target = path if parent is None else path.name
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        pins.callback(os.close, fd)
        held, named = os.fstat(fd), os.stat(path, follow_symlinks=False)
        if held.st_uid != os.getuid() or held.st_mode & 0o022:
            raise OSError("another user could change this directory")
        if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino) or path.resolve(strict=True) != path:
            raise OSError("the path leads somewhere else")
        return fd

    def _occupy(directory: Path, name: str, pins: ExitStack) -> None:
        """Nothing to do: a directory cannot be made a link in place here."""

    def _make_dir(path: Path, parent: int, exist_ok: bool = False) -> None:
        try:
            os.mkdir(path.name, 0o700, dir_fd=parent)
        except FileExistsError:
            if not exist_ok:
                raise


def _span(values: dict[str, object]) -> TraceSpan:
    attributes = json.loads(str(values.pop("attributes_json")))
    return TraceSpan.model_validate({**values, "attributes": attributes})
