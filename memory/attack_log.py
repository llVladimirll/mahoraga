"""Durable memory (SQLite): history of blocked and suspicious requests."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

MAX_FIELD_CHARS = 2_000
MAX_DETAIL_CHARS = 200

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
    anomaly   REAL,
    session   TEXT,
    fingerprint TEXT,
    detail    TEXT
)
"""
# Columns added after the first release; older databases are upgraded in place.
ADDED_COLUMNS = {
    "score": "REAL", "verdict": "TEXT", "anomaly": "REAL", "session": "TEXT",
    # What the dashboard's "mark as normal" button needs, for a request the Brain flagged: a name for it
    # (``brain.exempt.fingerprint``) and a scrubbed, shortened view of what it carried.
    "fingerprint": "TEXT", "detail": "TEXT",
}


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
            # The Wheel joins attack rows to decoy samples by this opaque session id.
            conn.execute("CREATE INDEX IF NOT EXISTS idx_attacks_session ON attacks (session)")
            # The dashboard's time-window statistics.
            conn.execute("CREATE INDEX IF NOT EXISTS idx_attacks_ts ON attacks (ts)")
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
        session: str | None = None,
        fingerprint: str | None = None,
        detail: str | None = None,
    ) -> None:
        """Append one row. ``session`` is the opaque decoy session id for this client, if known."""
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO attacks (ts, client_ip, method, path, query, rule, action, score, verdict, anomaly, session,"
                " fingerprint, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                    session,
                    fingerprint,
                    detail[:MAX_DETAIL_CHARS] if detail else None,
                ),
            )
            conn.commit()

    def recent(self, limit: int = 50) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(
                "SELECT * FROM attacks ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
