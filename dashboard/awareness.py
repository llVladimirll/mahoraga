"""The Gate's awareness level, read from Redis (the Gate computes it; the dashboard only looks).

The key names must match ``gate/awareness.py`` (a test checks that they do): the dashboard image does
not contain the Gate's code.
"""

import json
import time
from collections.abc import Callable

from redis.exceptions import RedisError

STATE_KEY = "awareness:state"
EVENTS_KEY = "awareness:events"
UNKNOWN = {"level": "unknown", "since": None, "sessions": 0, "events": 0, "thefts": 0}


async def read(redis, window_seconds: int = 600, clock: Callable[[], float] = time.time) -> dict:
    """``{"level", "since", "sessions", "events", "thefts"}``; the level is "unknown" if Redis cannot be read."""
    try:
        raw = await redis.get(STATE_KEY)
        members = await redis.zrangebyscore(EVENTS_KEY, clock() - window_seconds, "+inf")
    except (RedisError, OSError):
        return dict(UNKNOWN)
    level, since = "calm", None
    if raw:
        try:
            state = json.loads(raw)
            level, since = str(state["level"]), float(state["since"])
        except (ValueError, KeyError, TypeError):
            pass  # a damaged state counts as calm, as it does in the Gate
    texts = [m.decode() if isinstance(m, bytes) else m for m in members]
    return {
        "level": level,
        "since": since,
        "events": len(texts),
        "sessions": len({t.partition(":")[0] for t in texts}),
        "thefts": sum(t.partition(":")[2].startswith("honeytoken:") for t in texts),
    }
