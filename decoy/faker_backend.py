"""The Faker decoy: answers from a definition, with generated fake data only."""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from decoy import traps
from decoy.backend import DecoyBackend, DecoyRequest, DecoyResponse
from decoy.generator import Generator, NotFound
from decoy.honeytoken import HoneytokenTracker
from decoy.schema import (Definition, Endpoint, HoneytokenField, Items, Node, Obj, Static, Value,
                          load_definition)

log = logging.getLogger("decoy")

JSON = "application/json; charset=utf-8"
MIMIC_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
SIGNAL_TRAP = "trap-hit"

# What a trap answers: a believable list of fake accounts plus a tracked token as bait.
_TRAP_NODE = Obj({
    "status": Value("const", {"value": "success"}),
    "data": Items(3, 6, Obj({"id": Value("int", {"range": [1, 500]}),
                             "email": Value("email", {}), "name": Value("name", {})})),
    "token": HoneytokenField(),
})


class FakerDecoy(DecoyBackend):
    """Serves fake responses described by a definition. Holds no real data and calls no service."""

    def __init__(self, definition: Definition, key: bytes) -> None:
        self._definition = definition
        self._tracker = HoneytokenTracker(key)  # also used to label sessions in the log
        self._generator = Generator(definition, key, self._tracker if definition.track_honeytokens else None)
        self._traps = {traps.normalise(path) for path in self._generator.trap_paths}
        self._armed_traps = {traps.normalise(path) for path in self._generator.armed_trap_paths}
        self._prefixes = {endpoint.path.strip("/").split("/")[0].lower() for endpoint in definition.endpoints}

    @classmethod
    def load(cls, path: Path, key: bytes) -> "FakerDecoy":
        """Read a definition file and build the decoy for this install's ``key``."""
        return cls(load_definition(path), key)

    @property
    def trap_paths(self) -> tuple[str, ...]:
        """This install's trap paths (the Gate watches for them on every request)."""
        return self._generator.trap_paths

    @property
    def armed_trap_paths(self) -> tuple[str, ...]:
        """The extra traps that are live only while the Gate asks for them (highest awareness level)."""
        return self._generator.armed_trap_paths

    def _is_trap(self, request: DecoyRequest) -> bool:
        path = traps.normalise(request.path)
        return path in self._traps or (request.armed and path in self._armed_traps)

    def handle(self, request: DecoyRequest) -> DecoyResponse:
        """Answer from a trap, a defined endpoint, or the fallback, and log the interaction."""
        method = "GET" if request.method == "HEAD" else request.method
        if self._is_trap(request):
            verdict, response = "trap", self._answer_trap(request)
        else:
            verdict, response = self._answer(method, request)
        if request.method == "HEAD":
            response = DecoyResponse(response.status, response.media_type, b"", response.headers, response.signal)
        self._log(request, verdict, response.signal)
        return response

    def _answer(self, method: str, request: DecoyRequest) -> tuple[str, DecoyResponse]:
        for endpoint in self._definition.endpoints:
            params = endpoint.match(method, request.path)
            if params is None:
                continue
            try:
                return "endpoint", self._render_endpoint(endpoint, params, request)
            except NotFound:
                break
        return self._fallback(method, request)

    def _render_endpoint(self, endpoint: Endpoint, params: dict[str, str], request: DecoyRequest) -> DecoyResponse:
        headers = {**self._definition.headers, **endpoint.headers}
        if isinstance(endpoint.response, Static):
            return self._static(endpoint.response, endpoint.status, headers, request.armed)
        data = self._generator.render(endpoint.response, params=params, session_id=request.session_id, path=request.path)
        return DecoyResponse(endpoint.status, JSON, json.dumps(data, separators=(",", ":")).encode(), headers)

    def _answer_trap(self, request: DecoyRequest) -> DecoyResponse:
        data = self._generator.render(_TRAP_NODE, params={}, session_id=request.session_id, path=request.path)
        return DecoyResponse(200, JSON, json.dumps(data, separators=(",", ":")).encode(),
                             dict(self._definition.headers), signal=SIGNAL_TRAP)

    def _fallback(self, method: str, request: DecoyRequest) -> tuple[str, DecoyResponse]:
        """``mimic`` answers believably under prefixes the app really uses; anything else is a 404.

        Future work (not built): infer the shape of the answer from observed traffic.
        """
        headers = dict(self._definition.headers)
        first_segment = request.path.strip("/").split("/")[0].lower()
        if self._definition.fallback == "mimic" and method in MIMIC_METHODS and first_segment in self._prefixes:
            body = {"status": "success", "data": []} if method == "GET" else {"status": "success"}
            return "fallback-mimic", DecoyResponse(200, JSON, json.dumps(body).encode(), headers)
        return "fallback-404", self._static(self._definition.not_found, 404, headers, request.armed)

    def _static(self, static: Static, status: int, headers: dict[str, str], armed: bool = False) -> DecoyResponse:
        return DecoyResponse(status, static.media_type, self._generator.static_body(static, armed).encode(), headers)

    def _log(self, request: DecoyRequest, verdict: str, signal: str | None) -> None:
        """One JSON line per interaction. The path is truncated; nothing else a client sent is known."""
        record = {"ts": datetime.now(timezone.utc).isoformat(), "method": request.method,
                  "path": request.path[:200], "verdict": verdict, "signal": signal,
                  "session": self._tracker.tag_for(request.session_id)}
        log.log(logging.WARNING if signal else logging.INFO, json.dumps(record))
