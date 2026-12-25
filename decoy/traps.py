"""Trap paths: URLs that exist in no real app, so only an attacker (or scanner) asks for them.

A definition lists *templates* such as ``/rest/admin/export-{hex}``. ``{hex}`` becomes eight
hex digits derived from the install key, so every install has its own trap names and none
are ever written into the repository. The decoy serves them; the Gate watches for them on
every request.
"""

import hashlib
import hmac
import re
from collections.abc import Iterable
from pathlib import Path

import yaml

MAX_TRAPS = 10
PLACEHOLDERS = frozenset({"hex"})
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


class TrapError(ValueError):
    """A trap template or definition file that cannot be used."""


def check_templates(templates: object) -> tuple[str, ...]:
    """Validate the ``traps`` list of a definition and return it as a tuple."""
    if templates is None:
        return ()
    if not isinstance(templates, list) or len(templates) > MAX_TRAPS:
        raise TrapError(f"'traps' must be a list of at most {MAX_TRAPS} paths")
    for template in templates:
        if not isinstance(template, str) or not template.startswith("/"):
            raise TrapError(f"trap {template!r} must be a string starting with '/'")
        unknown = set(_PLACEHOLDER.findall(template)) - PLACEHOLDERS
        if unknown:
            raise TrapError(f"trap {template!r} uses unknown placeholders {sorted(unknown)}")
    return tuple(templates)


def resolve(templates: Iterable[str], key: bytes) -> tuple[str, ...]:
    """Fill in each template's ``{hex}`` from the install key (same key, same paths)."""
    paths = []
    for template in templates:
        digest = hmac.new(key, f"trap:{template}".encode(), hashlib.sha256).hexdigest()[:8]
        paths.append(template.replace("{hex}", digest))
    return tuple(paths)


def normalise(path: str) -> str:
    """The form in which paths are compared: lower case, no trailing slash."""
    return path.rstrip("/").lower() or "/"


def load_templates(definition_path: Path) -> tuple[str, ...]:
    """Read only the ``traps`` list of a definition file (the Gate needs nothing else)."""
    return _read_lists(definition_path)[0]


def load_armed_templates(definition_path: Path) -> tuple[str, ...]:
    """Read only the ``armed_traps`` list: extra traps that are live only at the highest awareness level."""
    return _read_lists(definition_path)[1]


def _read_lists(definition_path: Path) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        document = yaml.safe_load(definition_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise TrapError(f"{definition_path}: cannot read definition: {error}") from error
    if not isinstance(document, dict):
        raise TrapError(f"{definition_path}: a definition must be a mapping")
    return check_templates(document.get("traps")), check_templates(document.get("armed_traps"))
