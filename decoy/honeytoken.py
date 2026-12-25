"""Signed honeytokens: fake login tokens that prove theft when they come back.

A honeytoken looks like an HS256 JWT. Its signature is an HMAC under the install key, so
the Gate can recognise one of ours in any request without storing anything: a client that
presents a token the decoy handed out has used data it could only have taken from the decoy.
The claims carry a short tag of the session it was issued to, so reuse from another address
can be told apart from the original holder.
"""

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass

# Anything shaped like header.payload.signature; the signature check decides if it is ours.
_JWT_SHAPE = re.compile(r"[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{43}")
_HEADER = b'{"alg":"HS256","typ":"JWT"}'
MAX_SCANNED_CHARS = 20_000
_DAY = 86_400


@dataclass(frozen=True)
class Honeytoken:
    """A honeytoken found in traffic."""

    token: str
    session_tag: str  # which session it was issued to (see HoneytokenTracker.tag_for)
    issued_at: int


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class HoneytokenTracker:
    """Mints honeytokens and recognises them later. Holds no state besides the key."""

    def __init__(self, key: bytes) -> None:
        self._key = key

    def tag_for(self, session_id: str) -> str:
        """A short, non-reversible label for a session (so raw session ids are never in a token)."""
        return hmac.new(self._key, f"sid:{session_id}".encode(), hashlib.sha256).hexdigest()[:8]

    def session_id_for(self, client_ip: str) -> str:
        """An opaque, stable session id for a client address (the raw address never goes to the decoy)."""
        return hmac.new(self._key, f"session:{client_ip}".encode(), hashlib.sha256).hexdigest()[:16]

    def mint(self, session_id: str, nonce: int, now: float) -> str:
        """Create a token for ``session_id``. ``nonce`` makes tokens differ; ``now`` is in seconds."""
        claims = {"sid": self.tag_for(session_id), "jti": f"{nonce & 0xFFFFFFFF:08x}",
                  "iat": int(now) // _DAY * _DAY}  # day precision: stable within a day
        header = _b64(_HEADER)
        payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
        return f"{header}.{payload}.{self._sign(f'{header}.{payload}')}"

    def find(self, *texts: str) -> list[Honeytoken]:
        """Every honeytoken of ours in ``texts`` (headers, query, body...). Others are ignored."""
        found = []
        for text in texts:
            for match in _JWT_SHAPE.finditer(text[:MAX_SCANNED_CHARS]):
                token = self._verify(match.group())
                if token:
                    found.append(token)
        return found

    def _sign(self, signing_input: str) -> str:
        return _b64(hmac.new(self._key, signing_input.encode(), hashlib.sha256).digest())

    def _verify(self, token: str) -> Honeytoken | None:
        header, payload, signature = token.split(".")
        if not hmac.compare_digest(signature, self._sign(f"{header}.{payload}")):
            return None
        try:
            claims = json.loads(_unb64(payload))
            return Honeytoken(token, str(claims["sid"]), int(claims["iat"]))
        except (ValueError, KeyError, TypeError):
            return None
