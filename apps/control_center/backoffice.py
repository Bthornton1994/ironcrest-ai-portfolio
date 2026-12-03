"""The synthetic system of record that approved actions write to.

It has its own file and deliberately does not deduplicate: a second call writes a second record.
Writing once is therefore the control center's job, and a failure to do it would show up here.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

from control_center.store import create_private_file

_PREFIX = {"create_work_order": "WO", "escalate_incident": "ESC", "export_vendor_rate_card": "EXP"}


class BackOffice:
    def __init__(self, path: str | Path):
        self._lock = threading.Lock()
        create_private_file(Path(path))
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10.0)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS records (seq INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT NOT NULL,"
            " tool_name TEXT NOT NULL, club_id TEXT NOT NULL, subject TEXT NOT NULL, note TEXT NOT NULL)"
        )

    def write(self, *, reference: str, tool_name: str, club_id: str, subject: str, note: str) -> dict[str, Any]:
        """Write one record. ``reference`` is the caller's key, kept so a write can be looked up later."""
        with self._lock:
            seq = self._db.execute(
                "INSERT INTO records (reference, tool_name, club_id, subject, note) VALUES (?, ?, ?, ?, ?)",
                (reference, tool_name, club_id, subject, note),
            ).lastrowid
        return self._result(seq, tool_name, club_id, subject)

    def find(self, reference: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, tool_name, club_id, subject FROM records WHERE reference = ? ORDER BY seq", (reference,)
            ).fetchall()
        return [self._result(*row) for row in rows]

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
