"""Decoy definitions: a YAML description of the app the decoy pretends to be.

The decoy program is the same for every app; only the definition changes. See
``decoy/definitions/juice-shop.yaml`` for a complete example. In short::

    app: my-app
    fallback: 404                 # mimic | 404: what to do for paths that are not listed
    endpoints:
      - path: /api/items/{id}
        method: GET               # optional, default GET
        response:
          type: object
          fields:
            id: int
            name: { type: product_name }
    traps:                        # paths no real app has; {hex} is random per install
      - /admin/export-{hex}
    honeytokens: { track: true }

A field is a type name (``int``) or a mapping (``{type: float, range: [1, 9]}``). Besides the
plain types in ``fakedata.py`` there are ``list`` (``count`` and ``item``), ``object``
(``fields``), ``honeytoken``, ``trap`` (a link to a trap path), and, for data that must agree
between endpoints, ``collection``/``row`` over shared tables. A mapping with no ``type`` is an
object of fields. A field that is itself *named* ``type`` therefore needs the explicit
``type: object`` form.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from decoy import traps
from decoy.fakedata import KINDS, SpecError, check_value

MAX_FILE_BYTES = 256_000
MAX_LIST_ITEMS = 500
MAX_TABLE_ROWS = 500
MAX_STATIC_CHARS = 20_000
# Nested lists multiply (500 x 500 x 500), so an endpoint also has a cap on what one response may generate.
MAX_VALUES_PER_RESPONSE = 20_000
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
FALLBACKS = ("mimic", "404")
STATIC_TYPES = {"html": "text/html; charset=utf-8", "text": "text/plain; charset=utf-8"}
_PARAM = re.compile(r"\{(\w+)\}")
_TRAP_LINK = re.compile(r"\{trap:(\d+)\}")
_ARMED_LINK = re.compile(r"\{armed_trap:(\d+)\}")


class DefinitionError(ValueError):
    """The definition file is unreadable or invalid."""


@dataclass(frozen=True)
class Value:
    """A single fake value of one type, with its hints."""

    kind: str
    args: Mapping[str, Any]


@dataclass(frozen=True)
class Obj:
    """A mapping of field names to nodes."""

    fields: Mapping[str, "Node"]


@dataclass(frozen=True)
class Items:
    """A list of ``low``..``high`` generated items."""

    low: int
    high: int
    item: "Node"


@dataclass(frozen=True)
class Table:
    """Rows of a shared collection (``limit`` caps how many)."""

    name: str
    limit: int | None


@dataclass(frozen=True)
class Row:
    """The row of a shared collection whose ``id`` equals the ``{by}`` path parameter."""

    name: str
    by: str


@dataclass(frozen=True)
class Param:
    """A numeric path parameter, echoed as a number (anything else is a miss)."""

    name: str


@dataclass(frozen=True)
class TrapLink:
    """The path of the n-th trap, planted in a response as bait."""

    index: int


@dataclass(frozen=True)
class HoneytokenField:
    """A tracked fake token."""


Node = Value | Obj | Items | Table | Row | Param | TrapLink | HoneytokenField


@dataclass(frozen=True)
class Static:
    """A whole response that is plain HTML or text (``{trap:N}`` in it becomes a trap path).

    ``armed_body``, if given, replaces ``body`` while the Gate is at its highest awareness level.
    Only it may link to the armed traps, so they are never advertised before they are live.
    """

    media_type: str
    body: str
    armed_body: str | None = None


@dataclass(frozen=True)
class Collection:
    """A shared table of fake rows, generated once per install."""

    count: int
    fields: Mapping[str, Value]


@dataclass(frozen=True)
class Endpoint:
    """One request pattern and its response."""

    methods: frozenset[str]
    pattern: re.Pattern
    path: str
    status: int
    headers: Mapping[str, str]
    response: Node | Static

    def match(self, method: str, path: str) -> dict[str, str] | None:
        """The path parameters if this endpoint answers the request, else None."""
        if method not in self.methods:
            return None
        found = self.pattern.fullmatch(path)
        return found.groupdict() if found else None


@dataclass(frozen=True)
class Definition:
    """A parsed, validated decoy definition."""

    app: str
    fallback: str
    headers: Mapping[str, str]
    collections: Mapping[str, Collection]
    endpoints: tuple[Endpoint, ...]
    trap_templates: tuple[str, ...]
    armed_trap_templates: tuple[str, ...]
    track_honeytokens: bool
    not_found: Static


def load_definition(path: Path) -> Definition:
    """Read and validate a definition file. Only plain YAML is accepted (no custom tags)."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise DefinitionError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise DefinitionError(f"{path}: cannot read definition: {error}") from error
    return parse_definition(document)


def parse_definition(document: Any) -> Definition:
    """Validate a definition already loaded from YAML."""
    if not isinstance(document, dict):
        raise DefinitionError("a definition must be a mapping")
    fallback = str(document.get("fallback", "404"))
    if fallback not in FALLBACKS:
        raise DefinitionError(f"fallback must be one of {FALLBACKS}, got {fallback!r}")
    try:
        templates = traps.check_templates(document.get("traps"))
        armed_templates = traps.check_templates(document.get("armed_traps"))
    except traps.TrapError as error:
        raise DefinitionError(str(error)) from error
    collections = {name: _parse_collection(name, spec)
                   for name, spec in _mapping(document, "collections").items()}
    endpoints = tuple(_parse_endpoint(index, raw, collections, len(templates), len(armed_templates))
                      for index, raw in enumerate(_list(document, "endpoints")))
    overlap = set(templates) & set(armed_templates)
    if overlap:
        raise DefinitionError(f"{sorted(overlap)} is listed in both 'traps' and 'armed_traps'")
    _reject_traps_that_shadow_endpoints(templates + armed_templates, endpoints)
    honeytokens = _mapping(document, "honeytokens")
    return Definition(
        app=str(document.get("app", "unnamed")),
        fallback=fallback,
        headers=_headers(document.get("headers"), "definition"),
        collections=collections,
        endpoints=endpoints,
        trap_templates=templates,
        armed_trap_templates=armed_templates,
        track_honeytokens=bool(honeytokens.get("track", True)),
        not_found=_parse_static(document.get("not_found", {"type": "text", "body": "Not Found"}),
                                "not_found", len(templates), len(armed_templates)),
    )


# --- collections and endpoints -----------------------------------------------------------

def _parse_collection(name: str, spec: Any) -> Collection:
    if not isinstance(spec, dict) or not isinstance(spec.get("fields"), dict) or not spec["fields"]:
        raise DefinitionError(f"collection {name!r} needs a 'fields' mapping")
    count = spec.get("count", 10)
    if not _is_int(count) or not 1 <= count <= MAX_TABLE_ROWS:
        raise DefinitionError(f"collection {name!r}: count must be 1-{MAX_TABLE_ROWS}")
    fields = {}
    for column, raw in spec["fields"].items():
        node = _parse_node(raw, f"collection {name!r}, field {column!r}", _Scope(sequence_ok=True))
        if not isinstance(node, Value):
            raise DefinitionError(f"collection {name!r}, field {column!r}: collections hold plain values only")
        fields[column] = node
    return Collection(count=count, fields=fields)


def _parse_endpoint(
    index: int, raw: Any, collections: Mapping[str, Collection], trap_count: int, armed_count: int = 0
) -> Endpoint:
    where = f"endpoint {index}"
    if not isinstance(raw, dict) or not isinstance(raw.get("path"), str) or not raw["path"].startswith("/"):
        raise DefinitionError(f"{where}: needs a 'path' starting with '/'")
    where = f"endpoint {raw['path']}"
    methods = raw.get("method", "GET")
    methods = [methods] if isinstance(methods, str) else methods
    if not isinstance(methods, list) or not methods or not {str(m).upper() for m in methods} <= METHODS:
        raise DefinitionError(f"{where}: method must be one or more of {sorted(METHODS)}")
    status = raw.get("status", 200)
    if not _is_int(status) or not 100 <= status <= 599:
        raise DefinitionError(f"{where}: status must be a number from 100 to 599")
    if "response" not in raw:
        raise DefinitionError(f"{where}: needs a 'response'")
    scope = _Scope(params=frozenset(_PARAM.findall(raw["path"])), collections=collections, trap_count=trap_count)
    response = raw["response"]
    is_static = isinstance(response, dict) and response.get("type") in STATIC_TYPES
    parsed = _parse_static(response, where, trap_count, armed_count) if is_static else _parse_node(response, where, scope)
    if not is_static:
        worst = worst_case_values(parsed, collections)
        if worst > MAX_VALUES_PER_RESPONSE:
            raise DefinitionError(f"{where}: one response could contain up to {worst:,} generated values "
                                  f"(the limit is {MAX_VALUES_PER_RESPONSE:,}); lower a list count")
    return Endpoint(
        methods=frozenset(str(m).upper() for m in methods),
        pattern=_path_pattern(raw["path"]),
        path=raw["path"],
        status=status,
        headers=_headers(raw.get("headers"), where),
        response=parsed,
    )


def worst_case_values(node: "Node | Static", collections: Mapping[str, "Collection"]) -> int:
    """The most values one response could contain: every list at its upper count, every table in full."""
    if isinstance(node, Obj):
        return sum(worst_case_values(child, collections) for child in node.fields.values()) or 1
    if isinstance(node, Items):
        return max(1, node.high * worst_case_values(node.item, collections))
    if isinstance(node, Table):
        table = collections.get(node.name)
        rows = table.count if table is not None else 1
        rows = min(rows, node.limit) if node.limit is not None else rows
        return max(1, rows * (len(table.fields) if table is not None else 1))
    if isinstance(node, Row):
        table = collections.get(node.name)
        return len(table.fields) if table is not None else 1
    return 1


def _path_pattern(path: str) -> re.Pattern:
    """``/api/Products/{id}`` becomes a regex; ``{name}`` matches one path segment."""
    parts = _PARAM.split(path.rstrip("/") or "/")
    body = "".join(f"(?P<{part}>[^/]+)" if position % 2 else re.escape(part) for position, part in enumerate(parts))
    return re.compile(body + "/?", re.IGNORECASE)


def _reject_traps_that_shadow_endpoints(templates: tuple[str, ...], endpoints: tuple[Endpoint, ...]) -> None:
    for template in templates:
        sample = template.replace("{hex}", "0" * 8)
        for endpoint in endpoints:
            if endpoint.pattern.fullmatch(sample):
                raise DefinitionError(f"trap {template!r} is also an endpoint ({endpoint.path}); a trap must be a path the app does not have")


# --- response nodes -----------------------------------------------------------------------

@dataclass(frozen=True)
class _Scope:
    """What a node may refer to: path parameters, shared tables, traps."""

    params: frozenset[str] = frozenset()
    collections: Mapping[str, Collection] | None = None
    trap_count: int = 0
    sequence_ok: bool = False


def _parse_node(raw: Any, where: str, scope: _Scope) -> Node:
    """A type name, a ``{type: ...}`` mapping, an implicit object, or a constant."""
    if isinstance(raw, str):
        return _value(raw, {}, where, scope)
    if isinstance(raw, (bool, int, float)):
        return Value("const", {"value": raw})
    if not isinstance(raw, dict):
        raise DefinitionError(f"{where}: expected a type name or a mapping, got {raw!r}")
    if not isinstance(raw.get("type"), str):  # no type: an object whose keys are the fields
        return Obj({str(name): _parse_node(child, f"{where}.{name}", scope) for name, child in raw.items()})
    kind, args = raw["type"], {key: value for key, value in raw.items() if key != "type"}
    builders = {"list": _list_node, "object": _object_node, "collection": _table_node, "row": _row_node,
                "param": _param_node, "trap": _trap_node, "honeytoken": _honeytoken_node}
    if kind in STATIC_TYPES:
        raise DefinitionError(f"{where}: '{kind}' can only be a whole response, not a field")
    if kind in builders:
        return builders[kind](args, where, scope)
    return _value(kind, args, where, scope)


def _value(kind: str, args: Mapping[str, Any], where: str, scope: _Scope) -> Value:
    if kind in ("list", "object", "collection", "row", "param", "trap", "honeytoken"):
        raise DefinitionError(f"{where}: type {kind!r} needs a mapping, e.g. {{type: {kind}, ...}}")
    try:
        check_value(kind, args, allow_sequence=scope.sequence_ok)
    except SpecError as error:
        hint = "; for fixed text write {type: const, value: ...}" if "unknown type" in str(error) else ""
        raise DefinitionError(f"{where}: {error}{hint}") from error
    return Value(kind, dict(args))


def _list_node(args: Mapping[str, Any], where: str, scope: _Scope) -> Items:
    _only(args, {"count", "item"}, where)
    count = args.get("count", 1)
    low, high = (count, count) if _is_int(count) else (count if isinstance(count, list) and len(count) == 2 else (None, None))
    if not (_is_int(low) and _is_int(high) and 0 <= low <= high <= MAX_LIST_ITEMS):
        raise DefinitionError(f"{where}: count must be a number or [min, max] within 0-{MAX_LIST_ITEMS}")
    if "item" not in args:
        raise DefinitionError(f"{where}: a list needs an 'item'")
    return Items(low, high, _parse_node(args["item"], f"{where}.item", scope))


def _object_node(args: Mapping[str, Any], where: str, scope: _Scope) -> Obj:
    _only(args, {"fields"}, where)
    if not isinstance(args.get("fields"), dict):
        raise DefinitionError(f"{where}: an object needs a 'fields' mapping")
    return Obj({str(name): _parse_node(child, f"{where}.{name}", scope) for name, child in args["fields"].items()})


def _table_node(args: Mapping[str, Any], where: str, scope: _Scope) -> Table:
    _only(args, {"name", "limit"}, where)
    _known_collection(args.get("name"), where, scope)
    limit = args.get("limit")
    if limit is not None and not (_is_int(limit) and limit >= 0):
        raise DefinitionError(f"{where}: limit must be a whole number")
    return Table(args["name"], limit)


def _row_node(args: Mapping[str, Any], where: str, scope: _Scope) -> Row:
    _only(args, {"collection", "by"}, where)
    _known_collection(args.get("collection"), where, scope)
    by = args.get("by", "id")
    if by not in scope.params:
        raise DefinitionError(f"{where}: 'row' needs '{{{by}}}' in the endpoint path")
    return Row(args["collection"], by)


def _param_node(args: Mapping[str, Any], where: str, scope: _Scope) -> Param:
    _only(args, {"name"}, where)
    if args.get("name") not in scope.params:
        raise DefinitionError(f"{where}: path parameter {args.get('name')!r} is not in the endpoint path")
    return Param(args["name"])


def _trap_node(args: Mapping[str, Any], where: str, scope: _Scope) -> TrapLink:
    _only(args, {"index"}, where)
    index = args.get("index", 0)
    if not _is_int(index) or not 0 <= index < scope.trap_count:
        raise DefinitionError(f"{where}: trap index {index!r} needs a matching entry in 'traps'")
    return TrapLink(index)


def _honeytoken_node(args: Mapping[str, Any], where: str, scope: _Scope) -> HoneytokenField:
    _only(args, set(), where)
    return HoneytokenField()


def _parse_static(raw: Any, where: str, trap_count: int, armed_count: int = 0) -> Static:
    if not isinstance(raw, dict) or raw.get("type") not in STATIC_TYPES or not isinstance(raw.get("body"), str):
        raise DefinitionError(f"{where}: expected {{type: html|text, body: '...'}}")
    _only(raw, {"type", "body", "armed_body"}, where)
    armed_body = raw.get("armed_body")
    if armed_body is not None and not isinstance(armed_body, str):
        raise DefinitionError(f"{where}: 'armed_body' must be text")
    for label, text in (("body", raw["body"]), ("armed_body", armed_body or "")):
        if len(text) > MAX_STATIC_CHARS:
            raise DefinitionError(f"{where}: {label} is longer than {MAX_STATIC_CHARS} characters")
        for index in _TRAP_LINK.findall(text):
            if int(index) >= trap_count:
                raise DefinitionError(f"{where}: {{trap:{index}}} needs a matching entry in 'traps'")
    if _ARMED_LINK.search(raw["body"]):
        raise DefinitionError(f"{where}: only 'armed_body' may link to {{armed_trap:N}}, or the trap would be advertised before it is live")
    for index in _ARMED_LINK.findall(armed_body or ""):
        if int(index) >= armed_count:
            raise DefinitionError(f"{where}: {{armed_trap:{index}}} needs a matching entry in 'armed_traps'")
    return Static(STATIC_TYPES[raw["type"]], raw["body"], armed_body)


# --- helpers -----------------------------------------------------------------------------

def _known_collection(name: Any, where: str, scope: _Scope) -> None:
    if scope.collections is None or name not in scope.collections:
        raise DefinitionError(f"{where}: unknown collection {name!r}")


def _only(args: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(args) - allowed
    if unknown:
        raise DefinitionError(f"{where}: unexpected {sorted(unknown)}; allowed: {sorted(allowed)}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _headers(raw: Any, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not all(isinstance(value, (str, int)) for value in raw.values()):
        raise DefinitionError(f"{where}: headers must be a mapping of names to values")
    return {str(name): str(value) for name, value in raw.items()}


def _mapping(document: dict, key: str) -> dict:
    value = document.get(key) or {}
    if not isinstance(value, dict):
        raise DefinitionError(f"'{key}' must be a mapping")
    return value


def _list(document: dict, key: str) -> list:
    value = document.get(key) or []
    if not isinstance(value, list):
        raise DefinitionError(f"'{key}' must be a list")
    return value


__all__ = ["Definition", "DefinitionError", "load_definition", "parse_definition", "KINDS"]
