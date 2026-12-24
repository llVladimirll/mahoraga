"""Decoy: a stand-in app that answers with fake data (Phase 5).

Started with ``uvicorn decoy.main:create_app --factory``. It reads no request bodies,
holds no real data and has no way to reach the real app: the compose file puts it on a
network that only the Gate shares.
"""

import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request, Response

from decoy.engine import Engine
from decoy.profile import Profile, load_profile

DEFAULT_PROFILE = Path(__file__).parent / "profiles" / "juice-shop.yml"
ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
log = logging.getLogger("decoy")


def create_app(profile: Profile | None = None, seed: int | None = None) -> FastAPI:
    """Build the decoy. Settings come from ``DECOY_PROFILE`` and ``DECOY_SEED`` when not given."""
    if profile is None:
        profile = load_profile(Path(os.environ.get("DECOY_PROFILE", DEFAULT_PROFILE)))
    if seed is None and os.environ.get("DECOY_SEED"):
        seed = int(os.environ["DECOY_SEED"])
    engine = Engine(profile, seed)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s decoy: %(message)s")
    log.info("decoy ready (profile=%s, collections=%d, routes=%d)",
             profile.name, len(profile.collections), len(profile.routes))

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/{path:path}", methods=ALL_METHODS)
    async def answer(request: Request, path: str) -> Response:
        # Only method and path are used: the query string and body are never read.
        result = engine.answer(request.method, request.url.path)
        log.info("%s %s -> %d", request.method, request.url.path[:200], result.status)
        return Response(result.body, result.status, result.headers, result.media_type)

    return app
