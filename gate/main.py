"""Gate: reverse proxy in front of the protected app (Phase 1: forward + log)."""

import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, Request, Response
from redis.asyncio import Redis

from brain.brain import Brain
from decoy.watch import DecoyWatch
from gate.access_log import log_request, setup_logging
from gate.config import Settings
from gate.firewall import Decision, Firewall
from gate.proxy import forward
from memory.attack_log import AttackLog
from memory.fast_store import FastStore

HEALTH_PATH = "/_gate/health"


def blocked_response(decision: Decision) -> Response:
    """Plain response for a blocked request; never reveals which rule matched."""
    headers = {"Retry-After": str(decision.retry_after)} if decision.retry_after else {}
    texts = {429: "Too many requests", 502: "Response blocked by Mahoraga"}
    text = texts.get(decision.status, "Blocked by Mahoraga")
    return Response(text, status_code=decision.status, headers=headers)


def load_watch(settings: Settings) -> DecoyWatch | None:
    """Trap and honeytoken watching, or None if it is off or cannot start (the Gate must still run)."""
    if not settings.decoy_key_file:
        return None
    try:
        definition = Path(settings.decoy_definition) if settings.decoy_definition else None
        return DecoyWatch.load(definition, Path(settings.decoy_key_file))
    except Exception:  # a decoy problem must never stop the firewall
        logging.getLogger("gate").exception("trap and honeytoken watching is off")
        return None


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    redis: Redis | None = None,
    brain: Brain | None = None,
    watch: DecoyWatch | None = None,
) -> FastAPI:
    """Build the Gate app. ``transport``, ``redis``, ``brain`` and ``watch`` let tests replace I/O."""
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
        app.state.firewall = Firewall(
            settings, FastStore(redis_client), AttackLog(settings.sqlite_path), models,
            watch or load_watch(settings),
        )
        yield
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
        body = await request.body()
        client_ip = request.client.host if request.client else "unknown"
        decision = await app.state.firewall.inspect(
            client_ip=client_ip,
            method=request.method,
            path=request.url.path,
            query=request.url.query,
            body=body,
            credentials=request.headers.get("authorization", "") + " " + request.headers.get("cookie", ""),
        )
        try:
            if decision:
                response = blocked_response(decision)
            else:
                response = await forward(app.state.client, request, body, client_ip)
                leak = await app.state.firewall.inspect_response(
                    client_ip=client_ip,
                    method=request.method,
                    path=request.url.path,
                    query=request.url.query,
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
            path=request.url.path,
            query=request.url.query,
            status=response.status_code,
            latency_ms=(time.perf_counter() - started) * 1000,
            request_bytes=len(body),
            response_bytes=len(response.body),
        )
        return response

    return app


app = create_app()
