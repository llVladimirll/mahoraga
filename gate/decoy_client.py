"""The Gate's side of the decoy: ask the decoy container for a fake answer."""

from urllib.parse import quote

import httpx

from decoy.backend import DecoyRequest, DecoyResponse

SESSION_HEADER = "X-Mahoraga-Session"
ARMED_HEADER = "X-Mahoraga-Armed"
_SKIP_HEADERS = {"content-length", "content-encoding", "transfer-encoding", "connection", "date", "server"}


class DecoyUnavailable(Exception):
    """The decoy did not give a usable answer (down, slow, or broken)."""


class RemoteDecoy:
    """Asks the decoy service over HTTP. Mirrors ``DecoyBackend.handle``, but async.

    Only the method, the path and an opaque session id are sent: never the query string,
    headers, cookies or body of the client's request.
    """

    def __init__(self, base_url: str, timeout: float, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base = httpx.URL(base_url)
        self._client = httpx.AsyncClient(timeout=timeout, transport=transport, follow_redirects=False)

    async def handle(self, request: DecoyRequest) -> DecoyResponse:
        # Percent-encode the path ourselves: a decoded '?' or '#' in it must not be read as a query.
        url = self._base.copy_with(raw_path=quote(request.path, safe="/").encode())
        headers = {SESSION_HEADER: request.session_id}
        if request.armed:
            headers[ARMED_HEADER] = "1"
        try:
            reply = await self._client.request(request.method, url, headers=headers)
        except httpx.HTTPError as error:
            raise DecoyUnavailable(type(error).__name__) from error
        if reply.status_code >= 500:
            raise DecoyUnavailable(f"decoy answered {reply.status_code}")
        headers = {name: value for name, value in reply.headers.items() if name.lower() not in _SKIP_HEADERS}
        return DecoyResponse(reply.status_code, reply.headers.get("content-type"), reply.content, headers)

    async def aclose(self) -> None:
        await self._client.aclose()
