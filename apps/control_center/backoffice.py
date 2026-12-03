"""The synthetic system of record that approved actions write to.

It has its own file, so it cannot share a transaction with the control store. It therefore enforces
the two rules that keep a request to one record itself, in the transaction that writes:

- ``reference`` is unique, so a second record for the same request cannot be stored.
- A write names its attempt. Once ``revoke`` has fenced an attempt, that attempt can never write,
  however late its writer wakes up.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

from control_center.store import create_or_verify_schema, create_private_file, immediate

SCHEMA_VERSION = 1

_SCHEMA = (
    """CREATE TABLE records (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  reference TEXT NOT NULL UNIQUE,
  attempt INTEGER NOT NULL CHECK (attempt >= 1),
  tool_name TEXT NOT NULL, club_id TEXT NOT NULL, subject TEXT NOT NULL, note TEXT NOT NULL)""",
    """CREATE TABLE fences (
  reference TEXT PRIMARY KEY,
  revoked_through INTEGER NOT NULL)""",
)

_PREFIX = {"create_work_order": "WO", "escalate_incident": "ESC", "export_vendor_rate_card": "EXP"}


class WriteFenced(Exception):
    """This attempt was revoked before it wrote. Nothing was written, and it never will be."""


class BackOffice:
    def __init__(self, path: str | Path):
        self._lock = threading.Lock()
        create_private_file(Path(path))
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10.0)
        try:
            with immediate(self._db, self._lock):
                create_or_verify_schema(self._db, _SCHEMA, SCHEMA_VERSION, "back office")
        except BaseException:
            self._db.close()
            raise

    def write(
        self, *, reference: str, attempt: int, tool_name: str, club_id: str, subject: str, note: str
    ) -> dict[str, Any]:
        """Write the one record for ``reference``.

        Raises ``WriteFenced`` for a revoked attempt, and ``sqlite3.IntegrityError`` if the record exists.
        """
        with immediate(self._db, self._lock):
            fence = self._db.execute("SELECT revoked_through FROM fences WHERE reference = ?", (reference,)).fetchone()
            if fence is not None and attempt <= fence[0]:
                raise WriteFenced
            seq = self._db.execute(
                "INSERT INTO records (reference, attempt, tool_name, club_id, subject, note) VALUES (?, ?, ?, ?, ?, ?)",
                (reference, attempt, tool_name, club_id, subject, note),
            ).lastrowid
        return self._result(seq, tool_name, club_id, subject)

    def revoke(self, reference: str, attempt: int) -> dict[str, Any] | None:
        """Return the record for ``reference``, or fence every attempt up to ``attempt`` if there is none.

        Both happen in one transaction. ``None`` therefore means that those attempts have not
        written and cannot write later.
        """
        with immediate(self._db, self._lock):
            row = self._db.execute(
                "SELECT seq, tool_name, club_id, subject FROM records WHERE reference = ?", (reference,)
            ).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO fences VALUES (?, ?) ON CONFLICT (reference)"
                    " DO UPDATE SET revoked_through = MAX(revoked_through, excluded.revoked_through)",
                    (reference, attempt),
                )
        return None if row is None else self._result(*row)

    @staticmethod
    def _result(seq: int | None, tool_name: str, club_id: str, subject: str) -> dict[str, Any]:
        return {"record_id": f"{_PREFIX[tool_name]}-{seq:04d}", "club_id": club_id, "subject": subject}

    def __len__(self) -> int:
        with self._lock:
            (count,) = self._db.execute("SELECT COUNT(*) FROM records").fetchone()
        return int(count)

    def close(self) -> None:
        with self._lock:
            self._db.close()
