"""Turns a profile into answers: builds the fake tables, then fills in response templates."""

import copy
import json
import secrets
from dataclasses import dataclass
from typing import Any

from decoy.fakedata import FakeFactory
from decoy.profile import Profile, Response


class RowNotFound(LookupError):
    """A ``$row`` directive found no matching row; the decoy answers with its fallback."""


@dataclass(frozen=True)
class Answer:
    """A finished response, ready to send."""

    status: int
    headers: dict[str, str]
    media_type: str | None
    body: bytes


class Engine:
    """Answers requests for one profile. Fake data is generated once, so repeated requests agree."""

    def __init__(self, profile: Profile, seed: int | None = None) -> None:
        self.profile = profile
        self.seed = seed if seed is not None else secrets.randbits(32)  # random per install
        self._factory = FakeFactory(self.seed)
        self._tables = {
            name: [
                {column: self._factory.make(spec, number) for column, spec in collection.fields.items()}
                for number in range(1, collection.count + 1)
            ]
            for name, collection in profile.collections.items()
        }

    def answer(self, method: str, path: str) -> Answer:
        """Find the first route that matches and render it, or render the fallback."""
        lookup = "GET" if method == "HEAD" else method
        for route in self.profile.routes:
            params = route.match(lookup, path)
            if params is not None:
                try:
                    return self._render(route.response, params, method)
                except RowNotFound:
                    break
        return self._render(self.profile.fallback, {}, method)

    def _render(self, response: Response, params: dict[str, str], method: str) -> Answer:
        headers = {**self.profile.headers, **response.headers}
        if response.media_type is None or method == "HEAD":
            return Answer(response.status, headers, response.media_type, b"")
        body = self._fill(response.body, params)
        if response.media_type.startswith("application/json"):
            payload = json.dumps(body, separators=(",", ":")).encode()
        else:
            payload = str(body).encode()
        return Answer(response.status, headers, response.media_type, payload)

    def _fill(self, node: Any, params: dict[str, str]) -> Any:
        if isinstance(node, list):
            return [self._fill(item, params) for item in node]
        if not isinstance(node, dict):
            return node
        if "$fake" in node:
            return self._factory.make(node["$fake"])
        if "$collection" in node:
            return copy.deepcopy(self._tables[node["$collection"]][: node.get("limit")])
        if "$row" in node:
            return copy.deepcopy(self._find_row(node["$row"], node.get("by", "id"), params))
        if "$param" in node:
            value = params[node["$param"]]
            return int(value) if value.isdigit() and len(value) < 10 else value
        return {key: self._fill(value, params) for key, value in node.items()}

    def _find_row(self, table: str, by: str, params: dict[str, str]) -> dict:
        wanted = params[by]
        for row in self._tables[table]:
            if str(row.get("id")) == wanted:
                return row
        raise RowNotFound(wanted)
