"""The Gate's side of the Wheel: load the rules it has learned and keep them fresh.

Rules live in Redis (one expiring key per rule). They are re-read every few seconds, so a
new rule takes effect without a restart and an expired or removed rule stops applying. Every
rule is validated before use (see ``brain.learned``): what is in Redis is never trusted.
"""

import json
import logging
import time

from redis.asyncio import Redis
from redis.exceptions import RedisError

from brain.learned import compile_learned
from brain.rules import Rule

log = logging.getLogger("gate.learned")
PREFIX = "wheel:rule:"
MAX_RULES = 200  # more than this is a sign of something wrong; the rest are ignored


class LearnedRules:
    """A cached, validated view of the rules the Wheel has activated."""

    def __init__(self, redis: Redis, refresh_seconds: float) -> None:
        self._redis = redis
        self._refresh = refresh_seconds
        self._rules: tuple[Rule, ...] = ()
        self._loaded_at: float | None = None

    @property
    def enabled(self) -> bool:
        return self._refresh > 0

    async def current(self) -> tuple[Rule, ...]:
        """The active rules. If Redis is unreachable, the last known rules keep applying."""
        if not self.enabled:
            return ()
        now = time.monotonic()
        if self._loaded_at is not None and now - self._loaded_at < self._refresh:
            return self._rules
        self._loaded_at = now  # also on failure, so an outage is not retried on every request
        try:
            self._rules = await self._load()
        except RedisError:
            log.warning("fast memory unavailable; keeping the previously learned rules")
        return self._rules

    async def _load(self) -> tuple[Rule, ...]:
        rules: list[Rule] = []
        async for key in self._redis.scan_iter(match=f"{PREFIX}*", count=200):
            name = key.decode() if isinstance(key, bytes) else key
            rule = self._parse(name[len(PREFIX):], await self._redis.get(key))
            if rule is not None:
                rules.append(rule)
            if len(rules) >= MAX_RULES:
                log.warning("more than %d learned rules; ignoring the rest", MAX_RULES)
                break
        return tuple(sorted(rules, key=lambda rule: rule.id))

    @staticmethod
    def _parse(family_id: str, raw: bytes | str | None) -> Rule | None:
        if raw is None:  # expired between the scan and the read
            return None
        try:
            pattern = json.loads(raw).get("pattern")
        except (ValueError, AttributeError):
            log.warning("ignoring learned rule %r: not valid JSON", family_id)
            return None
        rule = compile_learned(family_id, pattern)
        if rule is None:
            log.warning("ignoring learned rule %r: it does not meet the rule format", family_id)
        return rule
