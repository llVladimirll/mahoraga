"""Fast memory (Redis): rate counters, strike counters and IP bans."""

from redis.asyncio import Redis


class FastStore:
    """Short-lived, expiring state shared by every Gate worker."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def is_banned(self, ip: str) -> bool:
        return bool(await self._redis.exists(f"ban:{ip}"))

    async def ban(self, ip: str, seconds: int) -> None:
        await self._redis.set(f"ban:{ip}", 1, ex=seconds)

    async def count_request(self, ip: str, window_seconds: int) -> int:
        """Count a request in a fixed window and return the running total."""
        key = f"rate:{ip}"
        count = await self._redis.incr(key)
        if count == 1:
            await self._redis.expire(key, window_seconds)
        return int(count)

    async def add_strike(self, ip: str, window_seconds: int) -> int:
        """Count one blocked request against ``ip`` and return the total."""
        key = f"strikes:{ip}"
        count = await self._redis.incr(key)
        if count == 1:
            await self._redis.expire(key, window_seconds)
        return int(count)

    async def strikes(self, ip: str) -> int:
        """How many blocked requests ``ip`` has on record in the current window."""
        value = await self._redis.get(f"strikes:{ip}")
        return int(value) if value else 0

    async def send_to_decoy(self, ip: str, seconds: int) -> None:
        """Keep ``ip`` on the decoy for ``seconds``, so a decoy session stays coherent."""
        await self._redis.set(f"decoy:{ip}", 1, ex=seconds)

    async def is_on_decoy(self, ip: str) -> bool:
        return bool(await self._redis.exists(f"decoy:{ip}"))
