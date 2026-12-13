"""Gate: reverse proxy in front of the protected app (Phase 1: forward + log)."""

import time
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request, Response

from gate.access_log import log_request, setup_logging
from gate.config import Settings
from gate.proxy import forward

HEALTH_PATH = "/_gate/health"


def create_app(
    settings: Settings | None = None, transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    """Build the Gate app. ``transport`` lets tests replace the network."""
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
        yield
        await app.state.client.aclose()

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
        try:
            response = await forward(app.state.client, request, body, client_ip)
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
