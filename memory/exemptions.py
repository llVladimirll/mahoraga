"""Exempt patterns (Redis): requests an operator has said are normal, for a limited time.

The dashboard writes these (its own copy of the key format lives in ``dashboard/exemptions.py``; a test checks
they agree, because the dashboard image does not contain this package). The Gate only ever asks whether one
exists. An exemption never names an IP, and it expires on its own.
"""

from redis.asyncio import Redis

KEY_PREFIX = "exempt:"


class Exemptions:
    """Read access to the exemptions, for the Gate."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def is_exempt(self, fingerprint: str) -> bool:
        return bool(await self._redis.exists(f"{KEY_PREFIX}{fingerprint}"))
