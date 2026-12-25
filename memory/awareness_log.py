"""Durable history of awareness level changes (SQLite), for the dashboard and for review."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS awareness_changes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    from_level TEXT NOT NULL,
    to_level   TEXT NOT NULL,
    sessions   INTEGER NOT NULL,
    events     INTEGER NOT NULL,
    thefts     INTEGER NOT NULL
)
"""


class AwarenessLog:
    """One row each time the level changes. Holds counts only: no addresses, no sessions."""

    def __init__(self, path: str) -> None:
        self._path = path
        with closing(sqlite3.connect(path)) as conn:
            conn.execute(SCHEMA)
            conn.commit()

    def record(self, from_level: str, to_level: str, sessions: int, events: int, thefts: int) -> None:
        with closing(sqlite3.connect(self._path)) as conn:
            conn.execute(
                "INSERT INTO awareness_changes (ts, from_level, to_level, sessions, events, thefts) VALUES (?, ?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), from_level, to_level, sessions, events, thefts),
            )
            conn.commit()

    def recent(self, limit: int = 20) -> list[sqlite3.Row]:
        with closing(sqlite3.connect(self._path)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM awareness_changes ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
