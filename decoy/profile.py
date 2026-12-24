"""Decoy profiles: a YAML description of the app the decoy pretends to be.

The decoy program is the same for every app; only the profile changes. A profile has
``collections`` (tables of fake rows), ``routes`` (what to answer for which request)
and a ``fallback`` (what to answer for everything else). See
``decoy/profiles/juice-shop.yml`` for a complete example.

Response bodies are templates. A mapping with a ``$`` key is a directive:

* ``{$fake: email}``                   a fresh fake value
* ``{$collection: products, limit: 5}``  the rows of a collection
* ``{$row: products}``                 the row whose ``id`` equals the ``{id}`` in the path
* ``{$param: id}``                     a path parameter

Everything else is copied as is. The request's query string and body are never read,
so nothing an attacker sends can be echoed back.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from decoy.fakedata import SpecError, check_spec

MAX_PROFILE_BYTES = 256_000
MAX_COLLECTION_ROWS = 500
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
BODY_TYPES = {  # profile key -> media type
    "json": "application/json; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "text": "text/plain; charset=utf-8",
}
DIRECTIVES = frozenset({"$fake", "$collection", "$row", "$param"})
_PARAM = re.compile(r"\{(\w+)\}")


class ProfileError(ValueError):
    """The profile file is unreadable or invalid."""


@dataclass(frozen=True)
class Collection:
    """A table of fake rows, generated once when the decoy starts."""

    count: int
    fields: dict[str, Any]


@dataclass(frozen=True)
class Response:
    """What the decoy answers: a status, headers and a body template."""

    status: int
    media_type: str | None  # None means no body
    body: Any
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Route:
    """One request pattern and its response."""

    methods: frozenset[str]
    pattern: re.Pattern
    response: Response

    def match(self, method: str, path: str) -> dict[str, str] | None:
        """Return the path parameters if this route answers the request, else None."""
        if method not in self.methods:
            return None
        found = self.pattern.fullmatch(path)
        return found.groupdict() if found else None


@dataclass(frozen=True)
class Profile:
    """A parsed, validated decoy profile."""

    name: str
    headers: dict[str, str]
    collections: dict[str, Collection]
    routes: tuple[Route, ...]
    fallback: Response


def load_profile(path: Path) -> Profile:
    """Read and validate a profile file. Only plain YAML is accepted (no custom tags)."""
    try:
        if path.stat().st_size > MAX_PROFILE_BYTES:
            raise ProfileError(f"{path}: profile is larger than {MAX_PROFILE_BYTES} bytes")
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ProfileError(f"{path}: cannot read profile: {error}") from error
    return parse_profile(document)


def parse_profile(document: Any) -> Profile:
    """Validate a profile already loaded from YAML."""
    if not isinstance(document, dict):
        raise ProfileError("a profile must be a mapping")
    collections = {name: _parse_collection(name, spec)
                   for name, spec in _mapping(document, "collections").items()}
    routes = tuple(_parse_route(index, entry, collections)
                   for index, entry in enumerate(_list(document, "routes")))
    if "fallback" not in document:
        raise ProfileError("a profile needs a 'fallback' response")
    return Profile(
        name=str(document.get("name", "unnamed")),
        headers=_headers(document.get("headers"), "profile"),
        collections=collections,
        routes=routes,
        fallback=_parse_response(document["fallback"], "fallback", collections, params=frozenset()),
    )


def _parse_collection(name: str, spec: Any) -> Collection:
    if not isinstance(spec, dict) or not isinstance(spec.get("fields"), dict) or not spec["fields"]:
        raise ProfileError(f"collection {name!r} needs a 'fields' mapping")
    count = spec.get("count", 10)
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_COLLECTION_ROWS:
        raise ProfileError(f"collection {name!r}: count must be 1-{MAX_COLLECTION_ROWS}")
    for column, column_spec in spec["fields"].items():
        try:
            check_spec(column_spec, allow_sequence=True)
        except SpecError as error:
            raise ProfileError(f"collection {name!r}, field {column!r}: {error}") from error
    return Collection(count=count, fields=spec["fields"])


def _parse_route(index: int, entry: Any, collections: dict[str, Collection]) -> Route:
    where = f"route {index}"
    if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
        raise ProfileError(f"{where}: needs a 'path'")
    if not entry["path"].startswith("/"):
        raise ProfileError(f"{where}: path must start with '/'")
    methods = entry.get("method", "GET")
    methods = [methods] if isinstance(methods, str) else methods
    if not isinstance(methods, list) or not methods or not {str(m).upper() for m in methods} <= METHODS:
        raise ProfileError(f"{where}: method must be one or more of {sorted(METHODS)}")
    params = frozenset(_PARAM.findall(entry["path"]))
    return Route(
        methods=frozenset(str(m).upper() for m in methods),
        pattern=_path_pattern(entry["path"]),
        response=_parse_response(entry, where, collections, params),
    )


def _path_pattern(path: str) -> re.Pattern:
    """``/api/Products/{id}`` -> a regex; ``{name}`` matches one path segment."""
    parts = _PARAM.split(path.rstrip("/") or "/")
    pattern = "".join(
        f"(?P<{part}>[^/]+)" if position % 2 else re.escape(part) for position, part in enumerate(parts)
    )
    return re.compile(pattern + "/?", re.IGNORECASE)


def _parse_response(entry: Any, where: str, collections: dict[str, Collection],
                    params: frozenset[str]) -> Response:
    if not isinstance(entry, dict):
        raise ProfileError(f"{where}: needs a mapping")
    status = entry.get("status", 200)
    if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
        raise ProfileError(f"{where}: status must be a number from 100 to 599")
    bodies = [key for key in BODY_TYPES if key in entry]
    if len(bodies) > 1:
        raise ProfileError(f"{where}: give only one of {sorted(BODY_TYPES)}")
    body = entry[bodies[0]] if bodies else None
    _check_template(body, where, collections, params)
    return Response(
        status=status,
        media_type=BODY_TYPES[bodies[0]] if bodies else None,
        body=body,
        headers=_headers(entry.get("headers"), where),
    )


def _check_template(node: Any, where: str, collections: dict[str, Collection],
                    params: frozenset[str]) -> None:
    """Reject unknown directives, unknown collections and unknown path parameters."""
    if isinstance(node, list):
        for item in node:
            _check_template(item, where, collections, params)
    elif isinstance(node, dict):
        directives = [key for key in node if isinstance(key, str) and key.startswith("$")]
        if not directives:
            for value in node.values():
                _check_template(value, where, collections, params)
            return
        if len(directives) != 1 or directives[0] not in DIRECTIVES:
            raise ProfileError(f"{where}: use exactly one directive from {sorted(DIRECTIVES)}, got {directives}")
        _check_directive(directives[0], node, where, collections, params)


def _check_directive(directive: str, node: dict, where: str, collections: dict[str, Collection],
                     params: frozenset[str]) -> None:
    value = node[directive]
    if directive == "$fake":
        try:
            check_spec(value, allow_sequence=False)
        except SpecError as error:
            raise ProfileError(f"{where}: {error}") from error
    elif directive in ("$collection", "$row"):
        if value not in collections:
            raise ProfileError(f"{where}: {directive} refers to unknown collection {value!r}")
        if directive == "$row" and node.get("by", "id") not in params:
            raise ProfileError(f"{where}: $row needs a '{{{node.get('by', 'id')}}}' in the route path")
    elif value not in params:
        raise ProfileError(f"{where}: $param {value!r} is not in the route path")


def _headers(raw: Any, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not all(isinstance(v, (str, int)) for v in raw.values()):
        raise ProfileError(f"{where}: headers must be a mapping of names to values")
    return {str(name): str(value) for name, value in raw.items()}


def _mapping(document: dict, key: str) -> dict:
    value = document.get(key, {})
    if not isinstance(value, dict):
        raise ProfileError(f"'{key}' must be a mapping")
    return value


def _list(document: dict, key: str) -> list:
    value = document.get(key, [])
    if not isinstance(value, list):
        raise ProfileError(f"'{key}' must be a list")
    return value
