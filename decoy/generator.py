"""Turns definition nodes into fake data.

Data is consistent in two ways without storing anything:

* shared tables (``collection``/``row``) are generated once from the install key, so the
  same product has the same id and name in a list and on its detail page, across restarts;
* everything else is seeded from (install key, session id, path), so one client sees the
  same fake data every time it asks the same question, and two clients see different data.
"""

import copy
import hashlib
import time
from typing import Any

from decoy.fakedata import FakeFactory, FakerPool
from decoy.honeytoken import HoneytokenTracker
from decoy.schema import (Collection, Definition, HoneytokenField, Items, Node, Obj, Param, Row,
                          Static, Table, TrapLink, Value)
from decoy import traps


class NotFound(LookupError):
    """A node refers to something that does not exist (an unknown row, a non-numeric id)."""


class Generator:
    """Builds fake responses for one definition and one install key."""

    def __init__(self, definition: Definition, key: bytes, tracker: HoneytokenTracker | None) -> None:
        self._key = key
        self._tracker = tracker  # None: honeytoken fields become ordinary untracked tokens
        self._pool = FakerPool()
        self.trap_paths = traps.resolve(definition.trap_templates, key)
        self.armed_trap_paths = traps.resolve(definition.armed_trap_templates, key)
        self._tables = self._build_tables(definition.collections)

    def seed(self, *parts: str) -> int:
        """A stable number for ``parts``; unpredictable without the install key."""
        digest = hashlib.blake2b("\0".join(parts).encode(), key=self._key, digest_size=8).digest()
        return int.from_bytes(digest, "big")

    def render(self, node: Node, *, params: dict[str, str], session_id: str, path: str) -> Any:
        """Fake data for ``node``, the same for the same (session, path)."""
        factory = FakeFactory(self.seed("page", session_id, path), self._pool)
        return self._fill(node, factory, params, session_id)

    def static_body(self, static: Static, armed: bool = False) -> str:
        """The text of a fixed response, with ``{trap:N}`` (and, if armed, ``{armed_trap:N}``) filled in."""
        text = static.armed_body if armed and static.armed_body is not None else static.body
        for index, trap_path in enumerate(self.trap_paths):
            text = text.replace(f"{{trap:{index}}}", trap_path)
        for index, trap_path in enumerate(self.armed_trap_paths):
            text = text.replace(f"{{armed_trap:{index}}}", trap_path)
        return text

    def _build_tables(self, collections: dict[str, Collection]) -> dict[str, list[dict[str, Any]]]:
        factory = FakeFactory(self.seed("tables"), self._pool)
        return {
            name: [{column: factory.make(spec.kind, spec.args, number) for column, spec in table.fields.items()}
                   for number in range(1, table.count + 1)]
            for name, table in collections.items()
        }

    def _fill(self, node: Node, factory: FakeFactory, params: dict[str, str], session_id: str) -> Any:
        if isinstance(node, Value):
            return factory.make(node.kind, node.args)
        if isinstance(node, Obj):
            return {name: self._fill(child, factory, params, session_id) for name, child in node.fields.items()}
        if isinstance(node, Items):
            count = factory.rng.randint(node.low, node.high)
            return [self._fill(node.item, factory, params, session_id) for _ in range(count)]
        if isinstance(node, Table):
            return copy.deepcopy(self._tables[node.name][: node.limit])
        if isinstance(node, Row):
            return copy.deepcopy(self._find_row(node, params))
        if isinstance(node, Param):
            return self._numeric(params[node.name])
        if isinstance(node, TrapLink):
            return self.trap_paths[node.index]
        if isinstance(node, HoneytokenField):
            if self._tracker is None:
                return factory.make("token", {})
            return self._tracker.mint(session_id, nonce=factory.rng.getrandbits(32), now=time.time())
        raise TypeError(f"unsupported node {node!r}")

    def _find_row(self, node: Row, params: dict[str, str]) -> dict[str, Any]:
        wanted = params[node.by]
        for row in self._tables[node.name]:
            if str(row.get("id")) == wanted:
                return row
        raise NotFound(wanted)

    @staticmethod
    def _numeric(text: str) -> int:
        """Echo a path parameter only if it is a small number; never anything an attacker typed."""
        if text.isdigit() and len(text) < 10:
            return int(text)
        raise NotFound(text)
