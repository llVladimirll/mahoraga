"""Where learned rules live: Redis, one expiring key per rule, read by the Gate."""

import json
from datetime import timedelta

from redis import Redis

PREFIX = "wheel:rule:"


class RuleStore:
    """Writes learned rules for the Gate to pick up. A rule that is not re-learned simply expires."""

    def __init__(self, client: Redis) -> None:
        self._redis = client

    @property
    def redis(self) -> Redis:
        """The Redis connection, for read-only views that live outside the rule store."""
        return self._redis

    def activate(self, rule_id: str, pattern: str, ttl: timedelta, turn: int) -> bool:
        """Store a rule, or refresh its expiry if it is already active. Returns True if it is new."""
        key = f"{PREFIX}{rule_id}"
        created = not self._redis.exists(key)
        self._redis.set(key, json.dumps({"pattern": pattern, "turn": turn}), ex=int(ttl.total_seconds()))
        return created

    def is_active(self, rule_id: str) -> bool:
        return bool(self._redis.exists(f"{PREFIX}{rule_id}"))

    def active(self) -> dict[str, dict]:
        """Every active rule: id -> {"pattern", "turn", "ttl_seconds"}."""
        rules: dict[str, dict] = {}
        for key in self._redis.scan_iter(match=f"{PREFIX}*", count=200):
            raw = self._redis.get(key)
            if raw is None:
                continue
            name = key.decode() if isinstance(key, bytes) else key
            rules[name[len(PREFIX):]] = {**json.loads(raw), "ttl_seconds": self._redis.ttl(key)}
        return rules

    def remove(self, rule_id: str) -> bool:
        return bool(self._redis.delete(f"{PREFIX}{rule_id}"))
