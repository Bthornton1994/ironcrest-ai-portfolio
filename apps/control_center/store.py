"""Durable control state in one SQLite file.

It holds operators, approvals, executions, kill switches, budget caps, spend and the audit log.
Each decision and the audit entries that describe it commit in one ``BEGIN IMMEDIATE``
transaction, so there is never one without the other.

Idempotency claims and the synthetic back office are separate files, as they would be separate
systems. ``engine`` orders its steps so that a crash between any two of them can be recovered.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contracts.models import CLUB_IDS
from control_center.identity import ControlRefused, CredentialHash, Operator
from policy_guard import Clock, DeadLetterQueue
from policy_guard.resilience import DeadLetter

SCHEMA_VERSION = 2  # 2 added policy_fingerprint
GLOBAL = "global"
SCOPES = (GLOBAL, *CLUB_IDS)

MICRO = 1_000_000  # spend is counted in whole millionths of a simulated USD
MAX_CAP_MICRO = 1_000 * MICRO
DEFAULT_GLOBAL_CAP_MICRO = 5 * MICRO
DEFAULT_CLUB_CAP_MICRO = 2 * MICRO

_CLUB = "CHECK ({} IN ('downtown', 'westside', 'harbor'))"
_SCOPE = "CHECK (scope IN ('global', 'downtown', 'westside', 'harbor'))"
_ROLE = "CHECK ({} IN ('club_staff', 'club_manager', 'corporate_compliance'))"

# What an operator decided on. A trigger makes these columns immutable.
BINDING = (
    "approval_id", "agent_id", "on_behalf_of_role", "on_behalf_of_club", "tool_name", "args_json",
    "canonical_args_sha256", "target_club_id", "idempotency_key", "scope_key", "policy_version",
    "policy_fingerprint", "created_at_ms", "expires_at_ms",
)  # fmt: skip

_REQUEST_COLUMNS = f"""
  agent_id TEXT NOT NULL CHECK (agent_id GLOB 'agent:*'),
  on_behalf_of_role TEXT NOT NULL {_ROLE.format("on_behalf_of_role")},
  on_behalf_of_club TEXT NOT NULL {_CLUB.format("on_behalf_of_club")},
  tool_name TEXT NOT NULL,
  args_json TEXT NOT NULL,
  canonical_args_sha256 TEXT NOT NULL,
  target_club_id TEXT NOT NULL {_CLUB.format("target_club_id")},
  idempotency_key TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  policy_fingerprint TEXT NOT NULL CHECK (length(policy_fingerprint) = 64),"""

_SCHEMA = (
    f"""CREATE TABLE operators (
  operator_id TEXT PRIMARY KEY CHECK (operator_id GLOB 'operator:*'),
  role TEXT NOT NULL CHECK (role IN ('club_manager', 'corporate_compliance')),
  club_id TEXT NOT NULL {_CLUB.format("club_id")},
  salt BLOB NOT NULL, credential_hash BLOB NOT NULL, kdf_iterations INTEGER NOT NULL)""",
    f"""CREATE TABLE approvals (
  approval_id TEXT PRIMARY KEY,{_REQUEST_COLUMNS}
  scope_key TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
  decided_by TEXT REFERENCES operators (operator_id),
  CHECK (status NOT IN ('approved', 'denied', 'consumed') OR decided_by IS NOT NULL))""",
    """CREATE UNIQUE INDEX approvals_one_open_per_key ON approvals (scope_key)
  WHERE status IN ('pending', 'approved')""",
    f"""CREATE TRIGGER approvals_binding_is_immutable BEFORE UPDATE OF {", ".join(BINDING)} ON approvals
BEGIN SELECT RAISE(ABORT, 'approval binding is immutable'); END""",
    """CREATE TRIGGER approvals_final_status BEFORE UPDATE OF status ON approvals
WHEN OLD.status IN ('denied', 'expired', 'consumed') OR (NEW.status = 'consumed' AND OLD.status <> 'approved')
BEGIN SELECT RAISE(ABORT, 'approval status transition is not allowed'); END""",
    f"""CREATE TABLE executions (
  execution_id TEXT PRIMARY KEY,{_REQUEST_COLUMNS}
  scope_key TEXT NOT NULL UNIQUE,
  approval_id TEXT UNIQUE REFERENCES approvals (approval_id),
  status TEXT NOT NULL CHECK (status IN ('executing', 'unknown', 'dead_letter', 'succeeded')),
  attempts INTEGER NOT NULL CHECK (attempts >= 1),
  reason_code TEXT NOT NULL,
  result_json TEXT,
  updated_at_ms INTEGER NOT NULL,
  CHECK ((status = 'succeeded') = (result_json IS NOT NULL)))""",
    f"""CREATE TABLE kill_switches (
  scope TEXT PRIMARY KEY {_SCOPE},
  engaged INTEGER NOT NULL CHECK (engaged IN (0, 1)),
  changed_by TEXT REFERENCES operators (operator_id),
  reason TEXT NOT NULL, changed_at_ms INTEGER NOT NULL)""",
    f"""CREATE TABLE budget_caps (
  scope TEXT PRIMARY KEY {_SCOPE},
  cap_micro_usd INTEGER NOT NULL CHECK (typeof(cap_micro_usd) = 'integer'
    AND cap_micro_usd BETWEEN 0 AND {MAX_CAP_MICRO}),
  changed_by TEXT REFERENCES operators (operator_id),
  reason TEXT NOT NULL, changed_at_ms INTEGER NOT NULL)""",
    f"""CREATE TABLE spend (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  club_id TEXT NOT NULL {_CLUB.format("club_id")},
  tool_name TEXT NOT NULL,
  execution_id TEXT REFERENCES executions (execution_id),
  amount_micro_usd INTEGER NOT NULL CHECK (typeof(amount_micro_usd) = 'integer'))""",
    """CREATE TABLE audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms INTEGER NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  outcome TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  tool_name TEXT, club_id TEXT, subject_id TEXT, policy_version TEXT,
  detail_json TEXT NOT NULL)""",
    """CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END""",
    """CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END""",
    # INSERT OR REPLACE removes the old row without firing a DELETE trigger.
    """CREATE TRIGGER audit_log_no_replace BEFORE INSERT ON audit_log
WHEN EXISTS (SELECT 1 FROM audit_log WHERE seq = NEW.seq)
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END""",
)


def _schema_of(db: sqlite3.Connection) -> list[tuple[str, str, str]]:
    return db.execute(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()


def _expected_schema(statements: tuple[str, ...]) -> list[tuple[str, str, str]]:
    db = sqlite3.connect(":memory:")
    try:
        for statement in statements:
            db.execute(statement)
        return _schema_of(db)
    finally:
        db.close()


def create_or_verify_schema(db: sqlite3.Connection, statements: tuple[str, ...], version: int, name: str) -> bool:
    """Create the schema in a new file (returns True), or refuse a file that has any other one.

    Call it inside a write transaction, so that two processes cannot both create it.
    """
    (found_version,) = db.execute("PRAGMA user_version").fetchone()
    found = _schema_of(db)
    if found_version == 0 and not found:
        for statement in statements:
            db.execute(statement)
        db.execute(f"PRAGMA user_version = {version}")
        return True
    if found_version != version or found != _expected_schema(statements):
        raise ValueError(
            f"incompatible {name}: found schema version {found_version}, need {version} with its"
            " exact tables and triggers. There is no automatic upgrade; keep the file."
        )
    return False


@contextmanager
def immediate(db: sqlite3.Connection, lock: threading.Lock) -> Iterator[None]:
    """One ``BEGIN IMMEDIATE`` transaction: it holds the file's write lock from the start."""
    with lock:
        db.execute("BEGIN IMMEDIATE")
        try:
            yield
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def create_private_file(path: Path) -> None:
    """Create ``path`` readable by its owner only (POSIX). An existing file is left alone."""
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        pass


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    at_ms: int
    event: str
    actor: str
    outcome: str
    reason_code: str
    tool_name: str | None
    club_id: str | None
    subject_id: str | None
    policy_version: str | None
    detail: dict[str, Any]


class ControlTx:
    """One open write transaction."""

    def __init__(self, db: sqlite3.Connection, now_ms: int):
        self.db = db
        self.now_ms = now_ms

    def row(self, sql: str, *params: Any) -> dict[str, Any] | None:
        cursor = self.db.execute(sql, params)
        found = cursor.fetchone()
        return None if found is None else {c[0]: v for c, v in zip(cursor.description, found, strict=True)}

    def insert(self, table: str, **values: Any) -> None:
        marks = ", ".join("?" * len(values))
        self.db.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({marks})", tuple(values.values()))

    def audit(
        self,
        event: str,
        actor: str,
        outcome: str,
        reason_code: str,
        *,
        about: dict[str, Any] | None = None,
        tool_name: str | None = None,
        club_id: str | None = None,
        subject_id: str | None = None,
        policy_version: str | None = None,
        **detail: Any,
    ) -> None:
        """Append an entry. ``about`` is an approval or execution row that fills the subject columns."""
        if about is not None:
            tool_name, club_id = about["tool_name"], about["target_club_id"]
            subject_id = about.get("execution_id") or about["approval_id"]
            policy_version = policy_version or about["policy_version"]
        self.insert(
            "audit_log",
            at_ms=self.now_ms,
            event=event,
            actor=actor,
            outcome=outcome,
            reason_code=reason_code,
            tool_name=tool_name,
            club_id=club_id,
            subject_id=subject_id,
            policy_version=policy_version,
            detail_json=json.dumps(detail, sort_keys=True),
        )

    # ----------------------------------------------------------------- kill switch and budget

    def require_running(self, *clubs: str) -> None:
        for scope in (GLOBAL, *sorted(set(clubs))):
            switch = self.row("SELECT engaged FROM kill_switches WHERE scope = ?", scope)
            if switch is None or switch["engaged"] != 0:
                raise ControlRefused("kill_switch_global" if scope == GLOBAL else "kill_switch_club")

    def spent(self, scope: str) -> int:
        where, params = ("", ()) if scope == GLOBAL else (" WHERE club_id = ?", (scope,))
        total = self.row(f"SELECT COALESCE(SUM(amount_micro_usd), 0) AS total FROM spend{where}", *params)
        assert total is not None
        return int(total["total"])

    def require_budget(self, club: str, cost_micro: int) -> None:
        for scope in (GLOBAL, club):
            cap = self.row("SELECT cap_micro_usd AS cap FROM budget_caps WHERE scope = ?", scope)
            if cap is None or self.spent(scope) + cost_micro > cap["cap"]:
                raise ControlRefused("budget_exceeded_global" if scope == GLOBAL else "budget_exceeded_club")

    def charge(self, club: str, tool_name: str, cost_micro: int, execution_id: str | None = None) -> None:
        self.require_budget(club, cost_micro)
        self.insert(
            "spend", club_id=club, tool_name=tool_name, execution_id=execution_id, amount_micro_usd=cost_micro
        )

    # ----------------------------------------------------------------- executions

    def move(self, execution: dict[str, Any], status: str, reason: str, result: dict[str, Any] | None = None) -> None:
        """Change an execution's status, only if nobody changed it since ``execution`` was read."""
        updated = self.db.execute(
            "UPDATE executions SET status = ?, reason_code = ?, result_json = ?, updated_at_ms = ?, attempts = ?"
            " WHERE execution_id = ? AND status = ? AND attempts = ?",
            (
                status,
                reason,
                None if result is None else json.dumps(result, sort_keys=True),
                self.now_ms,
                execution["attempts"] + (status == "executing"),
                execution["execution_id"],
                execution["status"],
                execution["attempts"],
            ),
        ).rowcount
        if updated != 1:
            raise ControlRefused("execution_changed_concurrently")

    def dead_letter(self, execution: dict[str, Any], reason: str) -> None:
        """Nothing was written: keep the request and its key for replay, and return its spend."""
        self.move(execution, "dead_letter", reason)
        held = self.row(
            "SELECT COALESCE(SUM(amount_micro_usd), 0) AS total FROM spend WHERE execution_id = ?",
            execution["execution_id"],
        )
        assert held is not None
        if held["total"]:
            self.insert(
                "spend",
                club_id=execution["target_club_id"],
                tool_name=execution["tool_name"],
                execution_id=execution["execution_id"],
                amount_micro_usd=-held["total"],
            )


class ControlStore:
    """Opens the control file, creating it when it is new and empty.

    A file with another schema version, or whose tables or triggers were altered, is refused.
    """

    def __init__(self, path: str | Path, clock: Clock):
        self.path = Path(path)
        self.clock = clock
        self._lock = threading.Lock()  # one connection, shared by threads
        create_private_file(self.path)
        self._db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=10.0)
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._open_schema()
        except BaseException:
            self._db.close()
            raise

    def _open_schema(self) -> None:
        with self.transaction() as tx:
            if create_or_verify_schema(tx.db, _SCHEMA, SCHEMA_VERSION, "control store"):
                for scope in SCOPES:
                    tx.insert("kill_switches", scope=scope, engaged=0, reason="initial", changed_at_ms=tx.now_ms)
                    cap = DEFAULT_GLOBAL_CAP_MICRO if scope == GLOBAL else DEFAULT_CLUB_CAP_MICRO
                    tx.insert(
                        "budget_caps", scope=scope, cap_micro_usd=cap, reason="initial", changed_at_ms=tx.now_ms
                    )
                tx.audit("store_created", "system", "ok", "initial", schema_version=SCHEMA_VERSION)

    @contextmanager
    def transaction(self) -> Iterator[ControlTx]:
        with immediate(self._db, self._lock):
            # Read after the lock is held, so waiting for it cannot outlive a deadline.
            yield ControlTx(self._db, int(self.clock.now_ms()))

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ----------------------------------------------------------------- operators

    def enroll(self, operator: Operator, stored: CredentialHash) -> None:
        with self.transaction() as tx:
            if tx.row("SELECT 1 FROM operators WHERE operator_id = ?", operator.operator_id):
                raise ControlRefused("operator_already_enrolled")
            tx.insert(
                "operators",
                operator_id=operator.operator_id,
                role=operator.role,
                club_id=operator.club_id,
                salt=stored.salt,
                credential_hash=stored.digest,
                kdf_iterations=stored.iterations,
            )
            tx.audit("operator_enrolled", "system", "ok", "enrolled", subject_id=operator.operator_id)

    def operator(self, operator_id: str) -> tuple[Operator, CredentialHash] | None:
        row = self._read_one("SELECT * FROM operators WHERE operator_id = ?", operator_id)
        if row is None:
            return None
        return (
            Operator(row["operator_id"], row["role"], row["club_id"]),
            CredentialHash(row["salt"], row["credential_hash"], row["kdf_iterations"]),
        )

    # ----------------------------------------------------------------- reads

    def _read(self, sql: str, *params: Any) -> list[dict[str, Any]]:
        with self._lock:
            cursor = self._db.execute(sql, params)
            names = [c[0] for c in cursor.description]
            return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]

    def _read_one(self, sql: str, *params: Any) -> dict[str, Any] | None:
        rows = self._read(sql, *params)
        return rows[0] if rows else None

    def approval(self, approval_id: str) -> dict[str, Any] | None:
        return self._read_one("SELECT * FROM approvals WHERE approval_id = ?", approval_id)

    def approvals_for(self, tool_name: str) -> list[dict[str, Any]]:
        return self._read("SELECT * FROM approvals WHERE tool_name = ? ORDER BY created_at_ms", tool_name)

    def execution(self, execution_id: str) -> dict[str, Any] | None:
        return self._read_one("SELECT * FROM executions WHERE execution_id = ?", execution_id)

    def dead_letters(self) -> list[dict[str, Any]]:
        return self._read("SELECT * FROM executions WHERE status = 'dead_letter' ORDER BY updated_at_ms, execution_id")

    def spent(self, scope: str) -> int:
        with self.transaction() as tx:
            return tx.spent(scope)

    def audit_entries(self) -> list[AuditEntry]:
        entries = []
        for row in self._read("SELECT * FROM audit_log ORDER BY seq"):
            detail = json.loads(row.pop("detail_json"))
            entries.append(AuditEntry(**row, detail=detail))
        return entries


class SqliteDeadLetterQueue(DeadLetterQueue):
    """The shared dead-letter interface over the durable ``executions`` table.

    An execution is in the queue while its status is ``dead_letter``, so it cannot be queued and
    running at once, and it survives a restart with its original idempotency key.
    """

    def __init__(self, store: ControlStore):
        self._store = store

    @property
    def entries(self) -> list[DeadLetter]:  # type: ignore[override]
        return [
            DeadLetter(row["idempotency_key"], row["reason_code"], json.loads(row["args_json"]), row["attempts"])
            for row in self._store.dead_letters()
        ]

    def push(self, key: str, reason: str, payload: dict[str, Any], attempts: int) -> DeadLetter:
        """Queue the running execution whose scoped key is ``key``."""
        with self._store.transaction() as tx:
            execution = tx.row("SELECT * FROM executions WHERE scope_key = ? AND attempts = ?", key, attempts)
            if execution is None or execution["status"] != "executing":
                raise ControlRefused("execution_changed_concurrently")
            tx.dead_letter(execution, reason)
            tx.audit("execution_result", execution["agent_id"], "dead_lettered", reason, about=execution)
        return DeadLetter(execution["idempotency_key"], reason, payload, attempts)
