"""Forwarding logic: send a request to the upstream app and relay the reply."""

from collections.abc import Iterable

import httpx
from fastapi import Request, Response

# Headers that apply to a single connection and must not be forwarded.
HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
# Recomputed by the HTTP stack for the new connection.
RECOMPUTED = frozenset({"host", "content-length"})


def filter_headers(
    headers: Iterable[tuple[str, str]], *, drop: frozenset[str]
) -> list[tuple[str, str]]:
    """Return header pairs without the ones in ``drop`` (case-insensitive).

    Works on a list of pairs, not a dict, so repeated headers such as
    several ``Set-Cookie`` lines survive intact.
    """
    return [(k, v) for k, v in headers if k.lower() not in drop]


def build_upstream_headers(request: Request, client_ip: str) -> list[tuple[str, str]]:
    """Headers for the upstream request, with forwarding info added."""
    previous = request.headers.get("x-forwarded-for")
    replaced = {"x-forwarded-for", "x-forwarded-proto", "accept-encoding"}
    headers = filter_headers(request.headers.items(), drop=HOP_BY_HOP | RECOMPUTED | replaced)
    headers.append(("x-forwarded-for", f"{previous}, {client_ip}" if previous else client_ip))
    headers.append(("x-forwarded-proto", request.url.scheme))
    # Ask the app for plain bodies: the Gate (and later Exit Guard) must read
    # responses, and httpx cannot decode every encoding a browser accepts (br, zstd).
    headers.append(("accept-encoding", "identity"))
    return headers


async def read_body(request, limit: int) -> tuple[bytes, bool]:
    """Read the request body, giving up as soon as it is larger than ``limit`` bytes.

    Returns ``(body, too_large)``. A declared Content-Length over the limit is refused without reading
    anything; a body without one (chunked) is cut off the moment it passes the limit.
    """
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return b"", True
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return b"", True
        chunks.append(chunk)
    return b"".join(chunks), False


def inspection_target(request: Request) -> tuple[str, str]:
    """The (path, query) that rules, models and logs should read: the whole request target.

    ``request.url`` is rebuilt from the decoded path, so an encoded ``#`` or ``?`` in the path
    made everything after it look like a fragment or query and drop out of view, while the
    full raw target was still forwarded. The ASGI scope keeps the complete decoded path.
    """
    path = request.scope.get("path") or request.url.path
    query = request.scope.get("query_string", b"").decode("latin-1")
    return path, query


def raw_target(request: Request) -> str:
    """Request path and query exactly as the client sent them (no re-encoding)."""
    path = request.scope.get("raw_path") or request.url.path.encode()
    query = request.scope.get("query_string", b"")
    target = path + (b"?" + query if query else b"")
    return target.decode("latin-1")


async def forward(
    client: httpx.AsyncClient, request: Request, body: bytes, client_ip: str
) -> Response:
    """Forward ``request`` upstream and return the upstream reply unchanged.

    Raises httpx errors; the caller maps them to 502/504.
    """
    upstream = await client.request(
        request.method,
        raw_target(request),
        headers=build_upstream_headers(request, client_ip),
        content=body,
    )
    # httpx already decoded the body, so drop encoding/length headers.
    response = Response(content=upstream.content, status_code=upstream.status_code)
    pairs = filter_headers(
        upstream.headers.multi_items(), drop=HOP_BY_HOP | {"content-length", "content-encoding"}
    )
    for name, value in pairs:
        response.headers.append(name, value)  # append keeps repeated headers
    return response
