"""Login for the single admin: in-memory sessions, one CSRF token per session, and a throttle on failures."""

import hashlib
import hmac
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

MAX_SESSIONS = 100
MAX_TRACKED_CLIENTS = 10_000


def password_matches(given: str, expected: str) -> bool:
    """Constant-time comparison (of fixed-length digests, so the length of the password does not leak)."""
    return hmac.compare_digest(hashlib.sha256(given.encode()).digest(), hashlib.sha256(expected.encode()).digest())


@dataclass
class Session:
    csrf: str
    expires: float


class SessionStore:
    """Sessions live in memory: a restart logs everyone out, which is fine for one admin."""

    def __init__(self, lifetime_seconds: float, clock: Callable[[], float] = time.time) -> None:
        self._lifetime = lifetime_seconds
        self._clock = clock
        self._sessions: dict[str, Session] = {}

    def start(self) -> tuple[str, Session]:
        self._drop_expired()
        while len(self._sessions) >= MAX_SESSIONS:
            self._sessions.pop(next(iter(self._sessions)))  # the oldest
        token = secrets.token_urlsafe(32)
        session = Session(csrf=secrets.token_urlsafe(32), expires=self._clock() + self._lifetime)
        self._sessions[token] = session
        return token, session

    def get(self, token: str | None) -> Session | None:
        """The live session for ``token``; each use keeps it alive for another lifetime."""
        session = self._sessions.get(token or "")
        if session is None:
            return None
        now = self._clock()
        if session.expires <= now:
            self._sessions.pop(token, None)
            return None
        session.expires = now + self._lifetime
        return session

    def end(self, token: str | None) -> None:
        self._sessions.pop(token or "", None)

    def _drop_expired(self) -> None:
        now = self._clock()
        for token in [t for t, s in self._sessions.items() if s.expires <= now]:
            del self._sessions[token]


class LoginThrottle:
    """After ``max_failures`` wrong passwords from one client, that client waits ``lock_seconds``."""

    def __init__(self, max_failures: int, lock_seconds: float, clock: Callable[[], float] = time.time) -> None:
        self._max = max_failures
        self._lock = lock_seconds
        self._clock = clock
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    def wait_seconds(self, client: str) -> int:
        """0 if ``client`` may try now, otherwise how long until it may."""
        until = self._locked_until.get(client, 0.0)
        remaining = until - self._clock()
        if remaining <= 0:
            self._locked_until.pop(client, None)
            return 0
        return int(remaining) + 1

    def failure(self, client: str) -> None:
        if len(self._failures) >= MAX_TRACKED_CLIENTS:
            self._failures.clear()  # bounded memory beats perfect memory
        count = self._failures.get(client, 0) + 1
        if count >= self._max:
            self._locked_until[client] = self._clock() + self._lock
            count = 0
        self._failures[client] = count

    def success(self, client: str) -> None:
        self._failures.pop(client, None)
        self._locked_until.pop(client, None)
