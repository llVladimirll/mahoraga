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
RULES_SCHEMA = """
CREATE TABLE IF NOT EXISTS wheel_rules (
    rule_id     TEXT PRIMARY KEY,
    pattern     TEXT NOT NULL,
    family_size INTEGER NOT NULL,
    covers      INTEGER NOT NULL,
    first_turn  INTEGER NOT NULL,
    last_turn   INTEGER NOT NULL,
    expires_at  TEXT NOT NULL
)
"""
MODELS_SCHEMA = """
CREATE TABLE IF NOT EXISTS wheel_models (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    turn       INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    status     TEXT NOT NULL,
    version    INTEGER,
    metrics    TEXT NOT NULL,
    failures   TEXT NOT NULL
)
"""
# Added after the first release of wheel_rules; older databases are upgraded in place.
RULE_COLUMNS = {"examples": "TEXT", "retired_at": "TEXT", "retired_reason": "TEXT"}
MAX_SUMMARY_CHARS = 8_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TurnLog:
    """Append-only history of Wheel turns, in the same SQLite file as the attack log."""

    def __init__(self, path: str) -> None:
        self._path = path
        with closing(self._connect()) as conn:
            conn.execute(SCHEMA)
            conn.execute(RULES_SCHEMA)
            conn.execute(MODELS_SCHEMA)
            existing = {row[1] for row in conn.execute("PRAGMA table_info(wheel_rules)")}
            for column, kind in RULE_COLUMNS.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE wheel_rules ADD COLUMN {column} {kind}")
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

    def remember_rule(self, turn: int, rule_id: str, pattern: str, family_size: int, covers: int,
                      expires_at: datetime, examples: list[dict] | None = None) -> None:
        """Keep an audit record of every rule the Wheel activated (the live copy is in Redis and expires).

        ``examples`` are a few of the family's (scrubbed) requests, kept so the rule can be retired
        once a retrained model catches that family by itself.
        """
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO wheel_rules (rule_id, pattern, family_size, covers, first_turn, last_turn, expires_at, examples)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(rule_id) DO UPDATE SET last_turn = excluded.last_turn,"
                " family_size = excluded.family_size, covers = excluded.covers, expires_at = excluded.expires_at,"
                " examples = excluded.examples, retired_at = NULL, retired_reason = NULL",
                (rule_id, pattern, family_size, covers, turn, turn, expires_at.isoformat(),
                 json.dumps(examples or [])),
            )
            conn.commit()

    def retire_rule(self, rule_id: str, reason: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute("UPDATE wheel_rules SET retired_at = ?, retired_reason = ? WHERE rule_id = ?",
                         (_now(), reason, rule_id))
            conn.commit()

    def rule_examples(self, limit: int = 500) -> list[tuple[str, str, str]]:
        """Requests from families learned in earlier turns (retired rules included), newest first.

        Kept so what was learned is not forgotten when the samples age out of the collection window.
        """
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT examples FROM wheel_rules WHERE examples IS NOT NULL ORDER BY last_turn DESC, rule_id"
            ).fetchall()
        found: list[tuple[str, str, str]] = []
        for (raw,) in rows:
            try:
                for item in json.loads(raw):
                    found.append((str(item["path"]), str(item["query"]), str(item["body"])))
            except (ValueError, KeyError, TypeError):
                continue  # a damaged audit row must not stop a turn
        return list(dict.fromkeys(found))[:limit]

    def live_rules(self) -> list[sqlite3.Row]:
        """Audited rules that have not been retired (they may still have expired in Redis)."""
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM wheel_rules WHERE retired_at IS NULL ORDER BY rule_id").fetchall()

    def remember_model(self, turn: int, status: str, version: int | None, metrics: dict, failures: list[str]) -> None:
        """Record one retraining attempt and how the exam went."""
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO wheel_models (turn, created_at, status, version, metrics, failures) VALUES (?, ?, ?, ?, ?, ?)",
                (turn, _now(), status, version, json.dumps(metrics, sort_keys=True), json.dumps(failures)),
            )
            conn.commit()

    def last_model_attempt(self) -> datetime | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT created_at FROM wheel_models ORDER BY id DESC LIMIT 1").fetchone()
        return datetime.fromisoformat(row[0]) if row else None

    def models(self, limit: int = 20) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM wheel_models ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def rules(self) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM wheel_rules ORDER BY first_turn, rule_id").fetchall()
