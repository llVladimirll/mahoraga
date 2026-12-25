"""Durable memory (SQLite): requests the decoy handled, kept as training samples for the Wheel.

Only scrubbed text is stored (see ``gate.scrub``), and the client is identified by an opaque
session label, never an address.
"""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    session TEXT NOT NULL,
    method  TEXT NOT NULL,
    path    TEXT NOT NULL,
    query   TEXT NOT NULL,
    body    TEXT NOT NULL,
    source  TEXT NOT NULL,
    reason  TEXT NOT NULL,
    score   REAL,
    anomaly REAL
)
"""
INDEX = "CREATE INDEX IF NOT EXISTS idx_samples_session ON samples (session)"


class SampleStore:
    """Append-only store of scrubbed requests. ``source`` is ``decoy`` (served by it) or ``shadow`` (would have been)."""

    def __init__(self, path: str) -> None:
        self._path = path
        with closing(self._connect()) as conn:
            conn.execute(SCHEMA)
            conn.execute(INDEX)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=5)

    def record(self, *, session: str, method: str, path: str, query: str, body: str, source: str,
               reason: str, score: float | None = None, anomaly: float | None = None) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO samples (ts, session, method, path, query, body, source, reason, score, anomaly)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), session, method, path[:2000], query, body,
                 source, reason, score, anomaly),
            )
            conn.commit()

    def recent(self, limit: int = 50) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM samples ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
