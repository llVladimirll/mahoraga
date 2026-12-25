"""The Wheel's own durable log: one row per turn, so every decision can be audited later."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS wheel_turns (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    status      TEXT NOT NULL,
    summary     TEXT NOT NULL
)
"""
MAX_SUMMARY_CHARS = 8_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TurnLog:
    """Append-only history of Wheel turns, in the same SQLite file as the attack log."""

    def __init__(self, path: str) -> None:
        self._path = path
        with closing(self._connect()) as conn:
            conn.execute(SCHEMA)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=5)

    def begin(self) -> int:
        """Open a turn (status ``running``) and return its number."""
        with closing(self._connect()) as conn:
            cursor = conn.execute(
                "INSERT INTO wheel_turns (started_at, status, summary) VALUES (?, 'running', '{}')", (_now(),)
            )
            conn.commit()
            return int(cursor.lastrowid)

    def finish(self, turn: int, status: str, summary: dict) -> None:
        """Close a turn with its outcome and what it saw and decided."""
        text = json.dumps(summary, sort_keys=True)[:MAX_SUMMARY_CHARS]
        with closing(self._connect()) as conn:
            conn.execute(
                "UPDATE wheel_turns SET finished_at = ?, status = ?, summary = ? WHERE id = ?",
                (_now(), status, text, turn),
            )
            conn.commit()

    def recent(self, limit: int = 20) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM wheel_turns ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
