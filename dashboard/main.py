"""The dashboard API: login, live attack feed, stats, awareness, the Wheel's results, the decoy and exemptions."""

import asyncio
import hmac
import logging
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from redis.asyncio import Redis

from dashboard import awareness as awareness_view
from dashboard import decoy_api, exemptions_api
from dashboard.auth import LoginThrottle, Session, SessionStore, password_matches
from dashboard.config import DashboardSettings
from dashboard.decoy_store import DecoyConfigStore
from dashboard.exemptions import ExemptionBoard
from dashboard.live import stream
from dashboard.store import Store, StoreUnavailable

log = logging.getLogger("dashboard")

COOKIE = "mahoraga_session"
CSRF_HEADER = "x-csrf-token"
STATIC_DIR = Path(__file__).parent / "static"
WINDOWS = {"15m": 15, "1h": 60, "6h": 360, "24h": 1440, "7d": 10080}

# The page may load only its own files. Attack payloads are shown as text, never as HTML, and this is the
# second line of defence if that ever slips.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
FALLBACK_PAGE = ("<!doctype html><meta charset=utf-8><title>Mahoraga dashboard</title>"
                 "<p>The dashboard API is running. The web UI has not been built into this image.</p>")


def hostname(header: str) -> str:
    """The host part of a Host header, without the port: ``[::1]:8090`` -> ``[::1]``, ``localhost:8090`` -> ``localhost``."""
    if header.startswith("["):
        return header.split("]", 1)[0] + "]"
    return header.split(":", 1)[0]


class Login(BaseModel):
    password: str = Field(max_length=256)


def create_app(settings: DashboardSettings | None = None, *, redis: Redis | None = None,
               clock: Callable[[], float] = time.time) -> FastAPI:
    """Build the dashboard. ``redis`` and ``clock`` let tests replace I/O and time."""
    settings = settings or DashboardSettings.from_env()
    settings.check()
    store = Store(settings.sqlite_path)
    sessions = SessionStore(settings.session_minutes * 60, clock)
    throttle = LoginThrottle(settings.login_max_failures, settings.login_lock_seconds, clock)
    redis_client = redis or Redis.from_url(settings.redis_url, socket_timeout=2, socket_connect_timeout=2)
    allowed = set(settings.allowed_hosts)

    app = FastAPI(title="Mahoraga dashboard", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if hostname(request.headers.get("host", "")).lower() not in allowed:  # DNS rebinding: a page on another name must not reach this
            return JSONResponse({"error": "host not allowed"}, status_code=400)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def current_session(request: Request) -> Session:
        session = sessions.get(request.cookies.get(COOKIE))
        if session is None:
            raise HTTPException(status_code=401, detail="login required")
        return session

    def checked_session(request: Request, session: Session = Depends(current_session)) -> Session:
        """For anything that changes state: the session plus a matching CSRF token."""
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(sent, session.csrf):
            raise HTTPException(status_code=403, detail="bad CSRF token")
        return session

    def since(window: str) -> str:
        minutes = WINDOWS.get(window)
        if minutes is None:
            raise HTTPException(status_code=422, detail=f"window must be one of {sorted(WINDOWS)}")
        return (datetime.fromtimestamp(clock(), timezone.utc) - timedelta(minutes=minutes)).isoformat()

    async def unavailable_as_503(call, *args, **kwargs):
        try:
            return await asyncio.to_thread(call, *args, **kwargs)
        except StoreUnavailable as error:
            raise HTTPException(status_code=503, detail="database not ready: start the Gate first") from error

    # --- session -------------------------------------------------------------------------

    @app.get("/api/health")
    async def health() -> dict:
        return {"status": "ok"}

    @app.post("/api/login")
    async def login(body: Login, request: Request, response: Response) -> dict:
        client = request.client.host if request.client else "unknown"
        wait = throttle.wait_seconds(client)
        if wait:
            raise HTTPException(status_code=429, detail="too many attempts", headers={"Retry-After": str(wait)})
        if not password_matches(body.password, settings.password):
            throttle.failure(client)
            await asyncio.sleep(settings.login_delay_seconds)  # slows guessing even before the lock
            raise HTTPException(status_code=401, detail="wrong password")
        throttle.success(client)
        token, session = sessions.start()
        response.set_cookie(COOKIE, token, max_age=settings.session_minutes * 60, httponly=True,
                            samesite="strict", secure=settings.cookie_secure, path="/")
        return {"csrf": session.csrf}

    @app.post("/api/logout")
    async def logout(request: Request, response: Response, _: Session = Depends(checked_session)) -> dict:
        sessions.end(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/me")
    async def me(session: Session = Depends(current_session)) -> dict:
        return {"csrf": session.csrf}

    # --- monitoring (read-only) ----------------------------------------------------------

    @app.get("/api/attacks")
    async def attacks(after: int | None = Query(None, ge=0), limit: int = Query(100, ge=1, le=500),
                      action: str | None = Query(None, max_length=40), rule: str | None = Query(None, max_length=80),
                      q: str | None = Query(None, max_length=200), _: Session = Depends(current_session)) -> dict:
        rows = await unavailable_as_503(store.feed, after=after, limit=limit, action=action, rule=rule, text=q)
        return {"rows": rows}

    @app.get("/api/stats")
    async def stats(window: str = Query("1h"), _: Session = Depends(current_session)) -> dict:
        return await unavailable_as_503(store.stats, since(window))

    @app.get("/api/decoy-hits")
    async def decoy_hits(_: Session = Depends(current_session)) -> dict:
        return {"rows": await unavailable_as_503(store.decoy_hits)}

    @app.get("/api/awareness")
    async def awareness(_: Session = Depends(current_session)) -> dict:
        try:
            changes = await asyncio.to_thread(store.awareness_changes)
        except StoreUnavailable:
            changes = []
        return {"now": await awareness_view.read(redis_client, clock=clock), "changes": changes}

    @app.get("/api/wheel")
    async def wheel(_: Session = Depends(current_session)) -> dict:
        turns = await unavailable_as_503(store.wheel_turns)
        return {"turns": turns, "rules": await unavailable_as_503(store.wheel_rules),
                "models": await unavailable_as_503(store.wheel_models)}

    @app.get("/api/stream")
    async def live(request: Request, after: int | None = Query(None, ge=0), _: Session = Depends(current_session)):
        try:
            start = after if after is not None else await asyncio.to_thread(store.max_id)
        except StoreUnavailable:
            start = after or 0
        events = stream(
            store, settings,
            read_awareness=lambda: awareness_view.read(redis_client, clock=clock),
            stats_for=lambda: store.stats(since("1h")),
            after=start, disconnected=request.is_disconnected)
        return StreamingResponse(events, media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    # --- decoy configuration -------------------------------------------------------------

    decoy_api.register(app, store=DecoyConfigStore(Path(settings.decoy_config_dir)), shipped=Path(settings.decoy_definition),
                       current_session=current_session, checked_session=checked_session)

    # --- exemptions ("mark as normal") ----------------------------------------------------

    exemptions_api.register(app, store=store, board=ExemptionBoard(redis_client, clock), settings=settings,
                            current_session=current_session, checked_session=checked_session)

    # --- the web UI ----------------------------------------------------------------------

    if (STATIC_DIR / "index.html").is_file():
        app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
    else:
        @app.get("/", response_class=HTMLResponse)
        async def fallback() -> str:
            return FALLBACK_PAGE

    return app
