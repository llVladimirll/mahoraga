"""Awareness levels: how worried the firewall is right now (Calm, Alert, Critical).

The level comes from *hostile events* seen recently: a trap path asked for, a decoy honeytoken
used, a request blocked by a rule, a model-confident attack. Each event is kept in Redis with the
opaque session it came from, so the Gate can count **distinct sources**, not just events.

* Alert:    events from ``alert_sessions`` different sessions, or one confirmed honeytoken theft.
* Critical: events from ``critical_sessions`` different sessions, or a theft plus a second session.

One source on its own can therefore reach Alert only by stealing a honeytoken, and never Critical:
an attacker cannot push the firewall into a stricter mode for everyone just by being noisy.

What a higher level changes (``Posture``):

* the Brain's thresholds are lowered by a bounded factor (never below 80 % of normal), so more
  borderline requests are called attacks, and, with the decoy on, are sent to it;
* at Critical, clients that are already suspicious (a strike, or on the decoy) get a smaller share of
  the rate limit; everyone else keeps the normal limit;
* at Critical, extra trap paths are armed.

A raised level lasts at least ``hold_seconds`` and drops one step at a time once events age out of
the window, so it cannot flap and cannot get stuck: with no new events it always returns to Calm.
"""

import asyncio
import hashlib
import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from redis.asyncio import Redis
from redis.exceptions import RedisError

from gate.config import Settings

log = logging.getLogger("gate.awareness")

CALM, ALERT, CRITICAL = "calm", "alert", "critical"
LEVELS = (CALM, ALERT, CRITICAL)

EVENTS_KEY = "awareness:events"
STATE_KEY = "awareness:state"
MAX_EVENTS = 2_000  # a flood of events cannot grow Redis without limit
THEFT = "honeytoken"  # the event kind that means data was stolen from the decoy


@dataclass(frozen=True)
class Posture:
    """What the current level changes in the pipeline."""

    level: str = CALM
    block_factor: float = 1.0  # multiplied into the Brain's thresholds
    rate_factor: float = 1.0  # share of the rate limit that suspicious clients get
    armed: bool = False  # the extra traps are live


@dataclass(frozen=True)
class Signals:
    """What recent hostile events add up to."""

    sessions: int = 0
    events: int = 0
    thefts: int = 0


def posture_for(level: str, settings: Settings) -> Posture:
    if level == CRITICAL:
        return Posture(CRITICAL, settings.awareness_critical_factor, settings.awareness_critical_rate_factor, True)
    if level == ALERT:
        return Posture(ALERT, settings.awareness_alert_factor)
    return Posture()


def level_for(signals: Signals, settings: Settings) -> str:
    """The level these signals call for (before the hold and step-down rules)."""
    if signals.sessions >= settings.awareness_critical_sessions or (signals.thefts >= 1 and signals.sessions >= 2):
        return CRITICAL
    if signals.sessions >= settings.awareness_alert_sessions or signals.thefts >= 1:
        return ALERT
    return CALM


def session_of(client_ip: str) -> str:
    """A short opaque label for a client, so events can be counted per source without storing addresses."""
    return hashlib.sha256(f"awareness:{client_ip}".encode()).hexdigest()[:16]


class Awareness:
    """Records hostile events and tells the pipeline what posture to take."""

    def __init__(
        self,
        redis: Redis,
        settings: Settings,
        on_change: Callable[[str, str, Signals], None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._redis = redis
        self._s = settings
        self._on_change = on_change
        self._clock = clock
        self._posture = Posture()
        self._checked = float("-inf")
        self._lock = asyncio.Lock()

    async def note(self, session: str, kind: str) -> None:
        """Record one hostile event. Never raises: a Redis fault must not stop a request."""
        now = self._clock()
        member = f"{session}:{kind}:{uuid.uuid4().hex[:8]}"
        try:
            async with self._redis.pipeline(transaction=False) as pipe:
                pipe.zadd(EVENTS_KEY, {member: now})
                pipe.zremrangebyscore(EVENTS_KEY, "-inf", now - self._s.awareness_window_seconds)
                pipe.zremrangebyrank(EVENTS_KEY, 0, -(MAX_EVENTS + 1))
                pipe.expire(EVENTS_KEY, self._s.awareness_window_seconds + 60)
                await pipe.execute()
        except RedisError:
            log.warning("fast memory unavailable; hostile event not counted")
            return
        self._checked = float("-inf")  # look again on the next request: escalation should not wait

    async def posture(self) -> Posture:
        """The current posture, recomputed at most every ``refresh_seconds``."""
        now = self._clock()
        if now - self._checked < self._s.awareness_refresh_seconds:
            return self._posture
        async with self._lock:  # one request recomputes; the others use the last answer meanwhile
            if self._clock() - self._checked < self._s.awareness_refresh_seconds:
                return self._posture
            try:
                self._posture = await self._recompute(now)
            except RedisError:
                log.warning("fast memory unavailable; keeping the current awareness level")
            self._checked = self._clock()
        return self._posture

    async def signals(self, now: float | None = None) -> Signals:
        """Count the hostile events inside the window."""
        now = self._clock() if now is None else now
        members = await self._redis.zrangebyscore(EVENTS_KEY, now - self._s.awareness_window_seconds, "+inf")
        sessions: set[str] = set()
        thefts = 0
        for member in members:
            text = member.decode() if isinstance(member, bytes) else member
            session, _, rest = text.partition(":")
            sessions.add(session)
            thefts += rest.startswith(f"{THEFT}:")
        return Signals(len(sessions), len(members), thefts)

    async def stored(self) -> tuple[str, float]:
        """The level last decided, and when it took effect. Calm if there is none (the key expires)."""
        raw = await self._redis.get(STATE_KEY)
        if not raw:
            return CALM, 0.0
        try:
            state = json.loads(raw)
            level = state["level"] if state["level"] in LEVELS else CALM
            return level, float(state["since"])
        except (ValueError, KeyError, TypeError):
            return CALM, 0.0

    async def _recompute(self, now: float) -> Posture:
        signals = await self.signals(now)
        previous, since = await self.stored()
        level = self._settle(previous, since, level_for(signals, self._s), now)
        if level != previous:
            ttl = self._s.awareness_window_seconds + 2 * self._s.awareness_hold_seconds + 60
            await self._redis.set(STATE_KEY, json.dumps({"level": level, "since": now}), ex=ttl)
            log.warning("awareness: %s -> %s (%d session(s), %d event(s), %d theft(s))",
                        previous, level, signals.sessions, signals.events, signals.thefts)
            if self._on_change:
                try:
                    await asyncio.to_thread(self._on_change, previous, level, signals)
                except Exception:  # the history is for review; losing a row must not change the level
                    log.exception("could not record the awareness change")
        return posture_for(level, self._s)

    def _settle(self, previous: str, since: float, wanted: str, now: float) -> str:
        """Raise at once; drop only after the hold time, and only one step at a time."""
        step = LEVELS.index(wanted) - LEVELS.index(previous)
        if step >= 0:
            return wanted
        if now - since < self._s.awareness_hold_seconds:
            return previous
        return LEVELS[LEVELS.index(previous) - 1]
