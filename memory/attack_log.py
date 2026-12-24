"""Durable memory (SQLite): history of blocked and suspicious requests."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

MAX_FIELD_CHARS = 2_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS attacks (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    method    TEXT NOT NULL,
    path      TEXT NOT NULL,
    query     TEXT NOT NULL,
    rule      TEXT NOT NULL,
    action    TEXT NOT NULL,
    score     REAL,
    verdict   TEXT,
    anomaly   REAL
)
"""
# Columns added after the first release; older databases are upgraded in place.
ADDED_COLUMNS = {"score": "REAL", "verdict": "TEXT", "anomaly": "REAL"}


class AttackLog:
    """Append-only attack history. One short-lived connection per call."""

    def __init__(self, path: str) -> None:
        self._path = path
        with closing(self._connect()) as conn:
            conn.execute(SCHEMA)
            existing = {row[1] for row in conn.execute("PRAGMA table_info(attacks)")}
            for column, kind in ADDED_COLUMNS.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE attacks ADD COLUMN {column} {kind}")
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=5)

    def record(
        self,
        *,
        client_ip: str,
        method: str,
        path: str,
        query: str,
        rule: str,
        action: str,
        score: float | None = None,
        verdict: str | None = None,
        anomaly: float | None = None,
    ) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO attacks (ts, client_ip, method, path, query, rule, action, score, verdict, anomaly)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    datetime.now(timezone.utc).isoformat(),
                    client_ip,
                    method,
                    path[:MAX_FIELD_CHARS],
                    query[:MAX_FIELD_CHARS],
                    rule,
                    action,
                    score,
                    verdict,
                    anomaly,
                ),
            )
            conn.commit()

    def recent(self, limit: int = 50) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(
                "SELECT * FROM attacks ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
