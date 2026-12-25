"""The interface every decoy strategy implements.

A decoy sees only a method, a path and an opaque session id. It is never given the query
string, headers, cookies or body, so it cannot echo or store anything a client sent, and a
real user who was flagged by mistake leaks nothing to it.

Other strategies (a tarpit that answers slowly, a full mirror of the app) would implement
the same ``handle`` and could replace the Faker decoy without the Gate changing.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass(frozen=True)
class DecoyRequest:
    """What a decoy is allowed to know about a request."""

    method: str
    path: str
    session_id: str = ""  # stable and opaque, derived by the Gate; "" if unknown
    armed: bool = False  # the Gate is at its highest awareness level: the extra traps are live


@dataclass(frozen=True)
class DecoyResponse:
    """A fake answer, plus an optional signal about what the request revealed."""

    status: int
    media_type: str | None
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)
    signal: str | None = None  # e.g. "trap-hit": the client asked for a path only an attacker knows


class DecoyBackend(ABC):
    """A way of answering requests with fake data."""

    @abstractmethod
    def handle(self, request: DecoyRequest) -> DecoyResponse:
        """Answer one request. Must never touch real data or any other service."""
