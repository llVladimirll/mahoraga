"""Forwarding logic: send a request to the upstream app and relay the reply."""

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


def filter_headers(headers, *, drop: frozenset[str]) -> dict[str, str]:
    """Return headers without the ones in ``drop`` (case-insensitive)."""
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def build_upstream_headers(request: Request, client_ip: str) -> dict[str, str]:
    """Headers for the upstream request, with forwarding info added."""
    headers = filter_headers(request.headers, drop=HOP_BY_HOP | RECOMPUTED)
    previous = request.headers.get("x-forwarded-for")
    headers["x-forwarded-for"] = f"{previous}, {client_ip}" if previous else client_ip
    headers["x-forwarded-proto"] = request.url.scheme
    # Ask the app for plain bodies: the Gate (and later Exit Guard) must read
    # responses, and httpx cannot decode every encoding a browser accepts (br, zstd).
    headers["accept-encoding"] = "identity"
    return headers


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
    headers = filter_headers(
        upstream.headers, drop=HOP_BY_HOP | {"content-length", "content-encoding"}
    )
    return Response(content=upstream.content, status_code=upstream.status_code, headers=headers)
