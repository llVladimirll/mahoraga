"""Exemptions: patterns an operator has marked as normal, kept in Redis for a limited time.

The Gate honours them (``memory/exemptions.py``); this module writes them. The key format is copied here
because the dashboard image does not contain the Gate's code, and a test checks the two copies agree.

An exemption names a *pattern* (the fingerprint the Gate computed when it flagged a request), never an IP
or a session, and it always expires. The fingerprint is copied from the attack log row, never computed
here, so what the operator sees is exactly what the Gate will recognise.
"""

import json
import re
import time
from collections.abc import Callable

from redis.asyncio import Redis

KEY_PREFIX = "exempt:"
FINGERPRINT = re.compile(r"^[0-9a-f]{32}$")
SECONDS_PER_DAY = 86_400
MAX_NOTE_CHARS = 200
MAX_EXEMPTIONS = 500  # a ceiling, so a mistake or a script cannot fill Redis with keys


class TooMany(Exception):
    """The ceiling is reached; revoke some exemptions first."""


def clean_note(text: str) -> str:
    """One line, no control characters, at most ``MAX_NOTE_CHARS``: it is stored and shown back as text."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:MAX_NOTE_CHARS]


class ExemptionBoard:
    """Grant, list and revoke exemptions."""

    def __init__(self, redis: Redis, clock: Callable[[], float] = time.time) -> None:
        self._redis = redis
        self._clock = clock

    @staticmethod
    def key(fingerprint: str) -> str:
        if not FINGERPRINT.match(fingerprint):
            raise ValueError("not a fingerprint")
        return f"{KEY_PREFIX}{fingerprint}"

    async def grant(self, row: dict, days: int, note: str) -> dict:
        """Exempt the pattern behind an attack-log ``row`` for ``days`` days (renewing it if it already exists)."""
        key = self.key(row["fingerprint"])
        if not await self._redis.exists(key) and len(await self._keys()) >= MAX_EXEMPTIONS:
            raise TooMany(f"there are already {MAX_EXEMPTIONS} exemptions; revoke some first")
        now = self._clock()
        entry = {"created": now, "expires": now + days * SECONDS_PER_DAY, "days": days, "note": clean_note(note),
                 "attack_id": row["id"], "method": row["method"], "path": str(row["path"])[:200],
                 "rule": row["rule"], "detail": row.get("detail") or ""}
        await self._redis.set(key, json.dumps(entry), ex=days * SECONDS_PER_DAY)
        return {"fingerprint": row["fingerprint"], **entry}

    async def revoke(self, fingerprint: str) -> bool:
        return bool(await self._redis.delete(self.key(fingerprint)))

    async def listing(self) -> list[dict]:
        """Every live exemption, soonest to expire first. A key with a damaged value is still listed, so it can be revoked."""
        entries = []
        for key in await self._keys():
            raw, ttl = await self._redis.get(key), await self._redis.ttl(key)
            if raw is None:  # expired between the scan and the read
                continue
            try:
                entry = json.loads(raw)
                if not isinstance(entry, dict):
                    raise ValueError
            except ValueError:
                entry = {"damaged": True}
            name = (key.decode() if isinstance(key, bytes) else key)[len(KEY_PREFIX):]
            entries.append({"fingerprint": name, "seconds_left": max(ttl, 0), **entry})
        return sorted(entries, key=lambda e: e["seconds_left"])

    async def _keys(self) -> list:
        return [key async for key in self._redis.scan_iter(match=f"{KEY_PREFIX}*", count=200)]
