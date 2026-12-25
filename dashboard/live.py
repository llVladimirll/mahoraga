"""The live feed: new attack rows and the awareness level, as server-sent events."""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable

from dashboard.config import DashboardSettings
from dashboard.store import Store, StoreUnavailable

log = logging.getLogger("dashboard.live")

BATCH = 200
HEARTBEAT_TICKS = 15
STATS_TICKS = 5


def sse(event: str, data) -> str:
    """One server-sent event. JSON escapes newlines, so attacker text cannot end the event early."""
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


async def stream(
    store: Store,
    settings: DashboardSettings,
    read_awareness: Callable[[], Awaitable[dict]],
    stats_for: Callable[[], dict],
    after: int,
    disconnected: Callable[[], Awaitable[bool]],
) -> AsyncIterator[str]:
    """Yield events until the browser leaves (or ``settings.stream_max_ticks`` ticks, which tests use)."""
    last, ticks, quiet = after, 0, 0
    database_ok: bool | None = None
    awareness: dict | None = None
    yield sse("hello", {"after": last})
    while not await disconnected():
        sent = False
        try:
            rows = await asyncio.to_thread(store.feed, after=last, limit=BATCH)
            for row in rows:
                yield sse("attack", row)
                last, sent = row["id"], True
            if database_ok is not True:
                database_ok = True
                yield sse("status", {"database": "ok"})
            if ticks % STATS_TICKS == 0:
                yield sse("stats", await asyncio.to_thread(stats_for))
                sent = True
        except StoreUnavailable:
            if database_ok is not False:
                database_ok = False
                yield sse("status", {"database": "unavailable"})
            rows = []
        current = await read_awareness()
        if current != awareness:
            awareness, sent = current, True
            yield sse("awareness", current)
        quiet = 0 if sent else quiet + 1
        if quiet >= HEARTBEAT_TICKS:
            quiet = 0
            yield ": ping\n\n"  # keeps proxies from closing an idle connection
        ticks += 1
        if settings.stream_max_ticks and ticks >= settings.stream_max_ticks:
            return
        if len(rows) < BATCH:
            await asyncio.sleep(settings.poll_seconds)
