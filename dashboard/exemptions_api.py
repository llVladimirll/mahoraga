"""The exemption routes of the dashboard (login required; every change also needs the CSRF token).

"Mark as normal" names an attack-log row; the server looks up the fingerprint the Gate stored on it. The
browser never supplies a fingerprint to grant, so it cannot exempt a pattern the Gate did not flag.
"""

import asyncio
import logging
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from redis.exceptions import RedisError

from dashboard.config import DashboardSettings
from dashboard.exemptions import FINGERPRINT, MAX_NOTE_CHARS, ExemptionBoard, TooMany
from dashboard.store import Store, StoreUnavailable

log = logging.getLogger("dashboard.exemptions")


class Grant(BaseModel):
    attack_id: int = Field(ge=1)
    days: int | None = Field(None, ge=1)
    note: str = Field("", max_length=MAX_NOTE_CHARS)


def register(app: FastAPI, *, store: Store, board: ExemptionBoard, settings: DashboardSettings,
             current_session: Callable, checked_session: Callable) -> None:
    """Add the ``/api/exemptions`` routes to ``app``."""

    async def redis_as_503(call, *args):
        try:
            return await call(*args)
        except (RedisError, OSError) as error:
            raise HTTPException(status_code=503, detail="Redis is not reachable") from error

    @app.get("/api/exemptions")
    async def listing(_=Depends(current_session)) -> dict:
        return {"exemptions": await redis_as_503(board.listing), "default_days": settings.exemption_default_days,
                "max_days": settings.exemption_max_days}

    @app.post("/api/exemptions")
    async def grant(body: Grant, _=Depends(checked_session)) -> dict:
        days = body.days if body.days is not None else settings.exemption_default_days
        if days > settings.exemption_max_days:
            raise HTTPException(status_code=422, detail=f"an exemption lasts at most {settings.exemption_max_days} days")
        try:
            row = await asyncio.to_thread(store.exemptable_row, body.attack_id)
        except StoreUnavailable as error:
            raise HTTPException(status_code=503, detail="database not ready: start the Gate first") from error
        if row is None:
            raise HTTPException(status_code=404, detail="no such attack row")
        if not row["fingerprint"] or not FINGERPRINT.match(row["fingerprint"]):
            raise HTTPException(status_code=422, detail="this row was not flagged by the Brain, so there is no pattern to exempt")
        try:
            entry = await redis_as_503(board.grant, row, days, body.note)
        except TooMany as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        log.info("exemption granted for %d days (attack row %d, %s %s)", days, row["id"], row["method"], row["path"][:80])
        return entry

    @app.delete("/api/exemptions/{fingerprint}")
    async def revoke(fingerprint: str, _=Depends(checked_session)) -> dict:
        if not FINGERPRINT.match(fingerprint):
            raise HTTPException(status_code=422, detail="not a fingerprint")
        if not await redis_as_503(board.revoke, fingerprint):
            raise HTTPException(status_code=404, detail="no such exemption (it may have expired)")
        log.info("exemption revoked")
        return {"revoked": True}
