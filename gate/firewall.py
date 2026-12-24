"""Request pipeline: ban check, rate limit, keyword rules."""

import asyncio
import logging
from dataclasses import dataclass

from redis.exceptions import RedisError

from brain.rules import match_rules
from exit_guard.guard import ExitGuard, GuardLimits
from gate.config import Settings
from memory.attack_log import AttackLog
from memory.fast_store import FastStore

log = logging.getLogger("gate.firewall")


@dataclass(frozen=True)
class Decision:
    """A verdict that stops the request before it reaches the app."""

    status: int
    reason: str
    retry_after: int | None = None


class Firewall:
    """Decides whether a request may be forwarded. Returns None to allow."""

    def __init__(self, settings: Settings, store: FastStore, attack_log: AttackLog) -> None:
        self._s = settings
        self._store = store
        self._attacks = attack_log
        self._exit_guard = ExitGuard(
            GuardLimits(
                max_bytes=settings.exit_guard_max_bytes,
                bulk_rows=settings.exit_guard_bulk_rows,
                max_emails=settings.exit_guard_max_emails,
            )
        )

    async def inspect_response(
        self,
        *,
        client_ip: str,
        method: str,
        path: str,
        query: str,
        content_type: str,
        body: bytes,
    ) -> Decision | None:
        """Exit Guard: stop a response that leaks data. Logged, but no ban strike."""
        if not self._s.exit_guard_enabled:
            return None
        rule = self._exit_guard.inspect(content_type, body)
        if rule is None:
            return None
        await self._record(client_ip, method, path, query, rule, "response-blocked")
        return Decision(502, rule)

    async def inspect(
        self, *, client_ip: str, method: str, path: str, query: str, body: bytes
    ) -> Decision | None:
        try:
            return await self._inspect(client_ip, method, path, query, body)
        except RedisError:
            # Fail open: a memory outage must not take the protected app down.
            log.warning("fast memory unavailable; request allowed without checks")
            return None

    async def _inspect(
        self, client_ip: str, method: str, path: str, query: str, body: bytes
    ) -> Decision | None:
        if await self._store.is_banned(client_ip):
            return Decision(403, "banned")

        count = await self._store.count_request(client_ip, self._s.rate_limit_window)
        if count > self._s.rate_limit_requests:
            await self._record(client_ip, method, path, query, "rate-limit", "throttled")
            return Decision(429, "rate-limit", retry_after=self._s.rate_limit_window)

        rule = match_rules(path, query, body.decode("utf-8", errors="ignore"))
        if rule:
            await self._record(client_ip, method, path, query, rule.id, "blocked")
            strikes = await self._store.add_strike(client_ip, self._s.ban_seconds)
            if strikes >= self._s.ban_after_blocks:
                await self._store.ban(client_ip, self._s.ban_seconds)
            return Decision(403, rule.id)
        return None

    async def _record(
        self, client_ip: str, method: str, path: str, query: str, rule: str, action: str
    ) -> None:
        await asyncio.to_thread(
            self._attacks.record,
            client_ip=client_ip, method=method, path=path, query=query, rule=rule, action=action,
        )
