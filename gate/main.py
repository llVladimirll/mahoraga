"""Gate: reverse proxy in front of the protected app (Phase 1: forward + log)."""

import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, Response
from redis.asyncio import Redis

from brain.brain import Brain
from decoy.backend import DecoyRequest
from decoy.watch import DecoyWatch
from gate.access_log import log_request, setup_logging
from gate.awareness import Awareness
from gate.config import Settings
from gate.decoy_client import DecoyUnavailable, RemoteDecoy
from gate.learned_rules import LearnedRules
from gate.firewall import Decision, Firewall
from gate.proxy import forward, inspection_target, read_body
from memory.attack_log import AttackLog
from memory.awareness_log import AwarenessLog
from memory.exemptions import Exemptions
from memory.fast_store import FastStore
from memory.samples import SampleStore

HEALTH_PATH = "/_gate/health"


def blocked_response(decision: Decision) -> Response:
    """Plain response for a blocked request; never reveals which rule matched."""
    headers = {"Retry-After": str(decision.retry_after)} if decision.retry_after else {}
    texts = {413: "Request body too large", 429: "Too many requests", 502: "Response blocked by Mahoraga"}
    text = texts.get(decision.status, "Blocked by Mahoraga")
    return Response(text, status_code=decision.status, headers=headers)


def load_watch(settings: Settings) -> DecoyWatch | None:
    """Trap and honeytoken watching, or None if it is off or cannot start (the Gate must still run)."""
    if not settings.decoy_key_file:
        return None
    try:
        definition = Path(settings.decoy_definition) if settings.decoy_definition else None
        runtime = Path(settings.decoy_runtime_dir) if settings.decoy_runtime_dir else None
        return DecoyWatch.load(definition, Path(settings.decoy_key_file), runtime)
    except Exception:  # a decoy problem must never stop the firewall
        logging.getLogger("gate").exception("trap and honeytoken watching is off")
        return None


async def answer_from_decoy(app: FastAPI, decision, request: Request, client_ip: str, path: str, query: str):
    """Ask the decoy. Returns (response, decision): a response if it answered, else what to do instead.

    The decoy is sent only the method, the path and an opaque session id. If it cannot answer,
    the firewall falls back to what it would have done with the decoy off.
    """
    try:
        reply = await app.state.decoy.handle(DecoyRequest(request.method, path, decision.session, decision.armed))
    except DecoyUnavailable:
        fallback = await app.state.firewall.decoy_failed(
            decision, client_ip=client_ip, method=request.method,
            path=path, query=query,
        )
        return None, fallback
    return Response(reply.body, reply.status, reply.headers, reply.media_type), None


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    redis: Redis | None = None,
    brain: Brain | None = None,
    watch: DecoyWatch | None = None,
    decoy: RemoteDecoy | None = None,
    awareness: Awareness | None = None,
) -> FastAPI:
    """Build the Gate app. ``transport``, ``redis``, ``brain``, ``watch``, ``decoy`` and ``awareness`` let tests replace I/O."""
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        setup_logging(settings.log_level, settings.log_file)
        app.state.client = httpx.AsyncClient(
            base_url=settings.upstream_url,
            timeout=settings.upstream_timeout,
            transport=transport,
            follow_redirects=False,
        )
        redis_client = redis or Redis.from_url(settings.redis_url)
        models = brain or Brain.load(
            settings.model_dir, settings.brain_block_threshold, settings.brain_anomaly_threshold
        )
        level_tracker = awareness
        if level_tracker is None and settings.awareness_enabled:
            history = AwarenessLog(settings.sqlite_path)
            level_tracker = Awareness(
                redis_client, settings,
                on_change=lambda old, new, found: history.record(old, new, found.sessions, found.events, found.thefts),
            )
        app.state.firewall = Firewall(
            settings, FastStore(redis_client), AttackLog(settings.sqlite_path), models,
            watch or load_watch(settings), SampleStore(settings.sqlite_path),
            LearnedRules(redis_client, settings.learned_rules_refresh_seconds),
            level_tracker, Exemptions(redis_client),
        )
        app.state.decoy = decoy or (
            RemoteDecoy(settings.decoy_url, settings.decoy_timeout) if settings.decoy_mode == "on" else None
        )
        yield
        if app.state.decoy:
            await app.state.decoy.aclose()
        await app.state.client.aclose()
        await redis_client.aclose()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get(HEALTH_PATH)
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    )
    async def proxy(request: Request) -> Response:
        started = time.perf_counter()
        body, too_large = await read_body(request, settings.max_body_bytes)
        client_ip = request.client.host if request.client else "unknown"
        path, query = inspection_target(request)
        decision = await app.state.firewall.inspect(
            client_ip=client_ip,
            method=request.method,
            path=path,
            query=query,
            body=body,
            credentials=request.headers.get("authorization", "") + " " + request.headers.get("cookie", ""),
            too_large=too_large,
        )
        route = "app"
        try:
            response = None
            if decision and decision.decoy:
                response, decision = await answer_from_decoy(app, decision, request, client_ip, path, query)
            if response is not None:
                route = "decoy"
            elif decision:
                response = blocked_response(decision)
                route = "blocked"
            else:
                response = await forward(app.state.client, request, body, client_ip)
            if route != "blocked":  # the decoy's answers leave through Exit Guard like any other
                leak = await app.state.firewall.inspect_response(
                    client_ip=client_ip,
                    method=request.method,
                    path=path,
                    query=query,
                    content_type=response.headers.get("content-type", ""),
                    body=response.body,
                )
                if leak:
                    response = blocked_response(leak)
        except httpx.TimeoutException:
            response = Response("Upstream timeout", status_code=504)
        except httpx.HTTPError:
            response = Response("Bad gateway", status_code=502)
        log_request(
            client_ip=client_ip,
            method=request.method,
            path=path,
            query=query,
            status=response.status_code,
            latency_ms=(time.perf_counter() - started) * 1000,
            request_bytes=len(body),
            response_bytes=len(response.body),
            route=route,
        )
        return response

    return app


app = create_app()
