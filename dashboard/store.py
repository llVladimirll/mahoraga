"""Read-only access to the Gate's and the Wheel's SQLite database.

Every connection is opened ``mode=ro`` with ``query_only`` on, so nothing in the dashboard can change
what the Gate recorded, even through a bug. One short-lived connection per call, like the Gate's own.
"""

import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

log = logging.getLogger("dashboard.store")

FEED_COLUMNS = "id, ts, client_ip, method, path, query, rule, action, score, verdict, anomaly, session"
DECOY_ACTIONS = ("trap-hit", "honeytoken-used")
MAX_LIMIT = 500


class StoreUnavailable(Exception):
    """The database is missing, not set up yet, or briefly locked."""


def _like(text: str) -> str:
    """A LIKE pattern that matches ``text`` literally (``%`` and ``_`` are not wildcards)."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class Store:
    def __init__(self, path: str, timeout: float = 2.0) -> None:
        self._uri = f"file:{quote(str(Path(path).absolute()))}?mode=ro"
        self._timeout = timeout

    def _query(self, sql: str, params: tuple = ()) -> list[dict]:
        try:
            with closing(sqlite3.connect(self._uri, uri=True, timeout=self._timeout)) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA query_only = ON")
                return [dict(row) for row in conn.execute(sql, params)]
        except sqlite3.Error as error:
            log.warning("database not readable: %s", error)
            raise StoreUnavailable(str(error)) from error

    # --- the attack log ------------------------------------------------------------------

    def max_id(self) -> int:
        rows = self._query("SELECT COALESCE(MAX(id), 0) AS id FROM attacks")
        return int(rows[0]["id"])

    def feed(self, *, after: int | None = None, limit: int = 100, action: str | None = None,
             rule: str | None = None, text: str | None = None) -> list[dict]:
        """Attack rows in ascending id order: the rows after ``after``, or else the latest ``limit``."""
        limit = max(1, min(limit, MAX_LIMIT))
        where, params = [], []
        if after is not None:
            where.append("id > ?")
            params.append(after)
        if action:
            where.append("action = ?")
            params.append(action)
        if rule:
            where.append("rule = ?")
            params.append(rule)
        if text:
            where.append("(path LIKE ? ESCAPE '\\' OR query LIKE ? ESCAPE '\\' OR client_ip = ? OR session = ?)")
            params += [_like(text), _like(text), text, text]
        clause = f" WHERE {' AND '.join(where)}" if where else ""
        order = "ASC" if after is not None else "DESC"
        rows = self._query(f"SELECT {FEED_COLUMNS} FROM attacks{clause} ORDER BY id {order} LIMIT ?", (*params, limit))
        return rows if after is not None else rows[::-1]

    def stats(self, since: str) -> dict:
        """Counts for the rows recorded at or after ``since`` (an ISO timestamp, UTC)."""
        window = (since,)
        return {
            "by_action": self._query("SELECT action, COUNT(*) AS n FROM attacks WHERE ts >= ? GROUP BY action ORDER BY n DESC", window),
            "by_rule": self._query(
                "SELECT rule, action, COUNT(*) AS n FROM attacks WHERE ts >= ? GROUP BY rule, action ORDER BY n DESC LIMIT 12", window),
            "top_clients": self._query(
                "SELECT client_ip, COUNT(*) AS n FROM attacks WHERE ts >= ? GROUP BY client_ip ORDER BY n DESC LIMIT 8", window),
            "per_minute": self._query(
                "SELECT substr(ts, 1, 16) AS minute, action, COUNT(*) AS n FROM attacks WHERE ts >= ? "
                "GROUP BY minute, action ORDER BY minute", window),
            "total": self._query("SELECT COUNT(*) AS n, COUNT(DISTINCT client_ip) AS clients FROM attacks WHERE ts >= ?", window)[0],
        }

    def decoy_hits(self, limit: int = 50) -> list[dict]:
        """Trap hits and stolen honeytokens: the strongest evidence the Gate records."""
        marks = ",".join("?" for _ in DECOY_ACTIONS)
        rows = self._query(
            f"SELECT {FEED_COLUMNS} FROM attacks WHERE action IN ({marks}) ORDER BY id DESC LIMIT ?",
            (*DECOY_ACTIONS, max(1, min(limit, MAX_LIMIT))))
        return rows

    def awareness_changes(self, limit: int = 20) -> list[dict]:
        return self._query("SELECT * FROM awareness_changes ORDER BY id DESC LIMIT ?", (max(1, min(limit, 100)),))

    # --- what the Wheel keeps ------------------------------------------------------------

    def wheel_turns(self, limit: int = 15) -> list[dict]:
        turns = self._query("SELECT * FROM wheel_turns ORDER BY id DESC LIMIT ?", (max(1, min(limit, 100)),))
        for turn in turns:
            turn["summary"] = _parse_json(turn["summary"])
        return turns

    def wheel_rules(self) -> list[dict]:
        """Learned rules, newest first; ``examples`` are left out (they are attacker text, and long)."""
        return self._query(
            "SELECT rule_id, pattern, family_size, covers, first_turn, last_turn, expires_at, retired_at, retired_reason "
            "FROM wheel_rules ORDER BY last_turn DESC, rule_id LIMIT 100")

    def wheel_models(self, limit: int = 10) -> list[dict]:
        models = self._query("SELECT * FROM wheel_models ORDER BY id DESC LIMIT ?", (max(1, min(limit, 100)),))
        for model in models:
            model["metrics"], model["failures"] = _parse_json(model["metrics"]), _parse_json(model["failures"])
        return models


def _parse_json(text: str):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None
