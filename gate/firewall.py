"""Request pipeline: ban check, rate limit, keyword rules, Brain."""

import asyncio
import logging
from dataclasses import dataclass

from redis.exceptions import RedisError

from brain.brain import Brain
from brain.eyes import body_parts
from brain.rules import match_request
from decoy.watch import DecoyWatch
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

    def __init__(
        self,
        settings: Settings,
        store: FastStore,
        attack_log: AttackLog,
        brain: Brain | None = None,
        watch: DecoyWatch | None = None,
    ) -> None:
        self._s = settings
        self._store = store
        self._attacks = attack_log
        self._brain = brain or Brain()
        self._watch = watch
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
        self, *, client_ip: str, method: str, path: str, query: str, body: bytes, credentials: str = ""
    ) -> Decision | None:
        """Return a Decision to stop the request, or None to let it through.

        ``credentials`` is the text of the Authorization and Cookie headers. It is only
        compared against honeytokens, never logged or stored.
        """
        early = await self._check_ban_and_rate(client_ip, method, path, query)
        if early:
            return early
        await self._check_decoy_signals(client_ip, method, path, query, body, credentials)

        text = body.decode("utf-8", errors="ignore")
        rule = match_request(path, query, body_parts(text))
        if rule:
            await self._record(client_ip, method, path, query, rule.id, "blocked")
            await self._add_strike(client_ip)
            return Decision(403, rule.id)
        return await self._check_brain(client_ip, method, path, query, text)

    async def _check_ban_and_rate(
        self, client_ip: str, method: str, path: str, query: str
    ) -> Decision | None:
        try:
            if await self._store.is_banned(client_ip):
                return Decision(403, "banned")
            count = await self._store.count_request(client_ip, self._s.rate_limit_window)
        except RedisError:
            # Fail open: a memory outage must not take the protected app down.
            # Rules and the Brain below do not need Redis, so they still run.
            log.warning("fast memory unavailable; skipping ban and rate-limit checks")
            return None
        if count > self._s.rate_limit_requests:
            await self._record(client_ip, method, path, query, "rate-limit", "throttled")
            return Decision(429, "rate-limit", retry_after=self._s.rate_limit_window)
        return None

    async def _check_decoy_signals(
        self, client_ip: str, method: str, path: str, query: str, body: bytes, credentials: str
    ) -> None:
        """Log (and count as a strike) a request for a trap path or one using a honeytoken.

        Neither is a mistake a real user makes: trap paths exist in no real app, and a
        honeytoken can only have come from a decoy answer. The request is not stopped here;
        the other checks still run.
        """
        if self._watch is None:
            return
        if self._watch.is_trap(path):
            await self._record(client_ip, method, path, query, "decoy:trap", "trap-hit", verdict="attacker-confirmed")
            await self._add_strike(client_ip)
        text = body.decode("utf-8", errors="ignore")
        if self._watch.stolen_tokens(credentials, path, query, text):
            await self._record(client_ip, method, path, query, "decoy:honeytoken", "honeytoken-used",
                               verdict="theft-confirmed")
            await self._add_strike(client_ip)

    async def _add_strike(self, client_ip: str) -> None:
        """Count a blocked request against ``client_ip`` and ban repeat offenders."""
        try:
            strikes = await self._store.add_strike(client_ip, self._s.ban_seconds)
            if strikes >= self._s.ban_after_blocks:
                await self._store.ban(client_ip, self._s.ban_seconds)
        except RedisError:
            log.warning("fast memory unavailable; strike not recorded")

    async def _check_brain(
        self, client_ip: str, method: str, path: str, query: str, body: str
    ) -> Decision | None:
        """Ask the trained models. In shadow mode this only scores and logs."""
        if not self._brain.loaded:
            return None
        try:
            assessment = await asyncio.to_thread(self._brain.assess, path, query, body)
        except Exception:  # a model fault must never stop traffic
            log.exception("brain failed; request allowed")
            return None

        if assessment.verdict == "attack":
            enforce = self._s.brain_mode == "enforce"
            action = "blocked" if enforce else "shadow-block"
            await self._record(client_ip, method, path, query, "brain:pattern", action,
                               assessment.score, "attack", assessment.anomaly)
            if enforce:
                await self._add_strike(client_ip)
                return Decision(403, "brain:pattern")
        elif assessment.verdict == "unusual":
            # With the decoy off (the default) an unusual request is forwarded to the real app
            # and flagged in the attack log, so it can be reviewed and used as a training sample.
            await self._record(client_ip, method, path, query, "brain:anomaly", "unusual",
                               assessment.score, "unusual", assessment.anomaly)
        return None

    async def _record(
        self,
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
        await asyncio.to_thread(
            self._attacks.record,
            client_ip=client_ip, method=method, path=path, query=query,
            rule=rule, action=action, score=score, verdict=verdict, anomaly=anomaly,
        )
