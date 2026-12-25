"""A read-only look at the Gate's awareness level, for the Wheel's turn log and ``wheel.manage``.

The Gate computes and owns the level (it has to react within seconds); the Wheel only reads it.
The key names must match ``gate/awareness.py`` (a test checks that they do), because the Wheel
image does not contain the Gate's code.
"""

import json
import os
import time

from redis import Redis
from redis.exceptions import RedisError

STATE_KEY = "awareness:state"
EVENTS_KEY = "awareness:events"


def read(redis: Redis, window_seconds: int | None = None) -> dict:
    """``{"level", "since", "sessions", "events", "thefts"}``; the level is "unknown" if Redis cannot be read."""
    window = window_seconds or int(os.environ.get("AWARENESS_WINDOW_SECONDS", "600"))
    try:
        raw = redis.get(STATE_KEY)
        members = redis.zrangebyscore(EVENTS_KEY, time.time() - window, "+inf")
    except RedisError:
        return {"level": "unknown", "since": None, "sessions": 0, "events": 0, "thefts": 0}
    level, since = "calm", None
    if raw:
        try:
            state = json.loads(raw)
            level, since = str(state["level"]), float(state["since"])
        except (ValueError, KeyError, TypeError):
            pass  # a damaged state counts as calm, as it does in the Gate
    texts = [m.decode() if isinstance(m, bytes) else m for m in members]
    return {
        "level": level, "since": since, "events": len(texts),
        "sessions": len({t.partition(":")[0] for t in texts}),
        "thefts": sum(t.partition(":")[2].startswith("honeytoken:") for t in texts),
    }
