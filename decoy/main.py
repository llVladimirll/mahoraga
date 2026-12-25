"""Decoy service: serves fake responses over HTTP to the Gate (Phase 5).

Started with ``uvicorn decoy.main:create_app --factory``. It sees only a method, a path and
a session id (set by the Gate in ``X-Mahoraga-Session``), never a query string or body. The
compose file puts it on a network with no route to the real app, Redis or the internet.
"""

import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request, Response

from decoy.backend import DecoyBackend, DecoyRequest
from decoy.install import read_key
from decoy.reloading import ReloadingDecoy
from decoy.runtime import runtime_dir_from

DEFAULT_DEFINITION = Path(__file__).parent / "definitions" / "juice-shop.yaml"
DEFAULT_KEY_FILE = "/app/secrets/install.key"
SESSION_HEADER = "x-mahoraga-session"
ARMED_HEADER = "x-mahoraga-armed"
ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]


def create_app(backend: DecoyBackend | None = None) -> FastAPI:
    """Build the decoy service. Settings come from the environment unless a backend is given."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if backend is None:
        definition = Path(os.environ.get("DECOY_DEFINITION", DEFAULT_DEFINITION))
        key = read_key(Path(os.environ.get("DECOY_KEY_FILE", DEFAULT_KEY_FILE)),
                       wait_seconds=float(os.environ.get("DECOY_KEY_WAIT_SECONDS", "60")))
        # DECOY_RUNTIME_DIR: where the dashboard saves edits (read-only here). Empty switches hot reload off.
        backend = ReloadingDecoy(definition, runtime_dir_from(os.environ.get("DECOY_RUNTIME_DIR")), key)
    decoy = backend

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/{path:path}", methods=ALL_METHODS)
    async def answer(request: Request, path: str) -> Response:
        # Only method, path and session are passed on: the query string and body are never read.
        armed = request.headers.get(ARMED_HEADER) == "1"
        result = decoy.handle(DecoyRequest(request.method, request.url.path,
                                           request.headers.get(SESSION_HEADER, "")[:64], armed))
        return Response(result.body, result.status, result.headers, result.media_type)

    return app
