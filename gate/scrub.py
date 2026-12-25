"""Remove personal data from request text before it is kept as a training sample.

A request routed to the decoy may come from a real user the models misjudged, so what is
stored must not hold their password, token or email. Sensitive fields are redacted by name.
One exception keeps the samples useful: a value the caller recognises as an attack
(SQL injection typed into a password box, say) is kept, since that is exactly what the
Wheel needs to learn from, and a real password does not look like that. The caller decides
what "recognises" means; the Gate passes in the Brain, because anything the fixed rules
recognise was already blocked and never reaches a sample.
"""

import json
import re
from collections.abc import Callable
from typing import Any

from brain.rules import match_rules

MAX_INPUT_CHARS = 20_000
MAX_STORED_CHARS = 2_000
REDACTED = "[redacted]"

_SENSITIVE_NAME = re.compile(
    r"pass(word|wd|phrase)?|pwd|secret|token|auth|cookie|session|api[-_]?key|credential|card|cvv|ssn|iban",
    re.IGNORECASE,
)
# Every pattern that starts with an open-ended run (`[...]+`) begins with a lookbehind that only lets it start at the
# first character of that run. Without it, a long run with no `=`, `@` or `.` after it is retried from every
# position, which is quadratic: 20,000 characters of "x" took four seconds on the Gate's single event loop.
_PAIR = re.compile(r"(?<![^&=\s;,\"'])(?P<name>[^&=\s;,\"']+)=(?P<value>[^&\s;,\"']*)")
_GENERIC = (  # (pattern, replacement), applied to every value that is kept
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "[email]"),
    (re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[token]"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "[hex]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[number]"),
)


IsAttack = Callable[[str], bool]


def _by_rules(value: str) -> bool:
    return match_rules(value) is not None


def scrub_text(text: str, is_attack: IsAttack = _by_rules) -> str:
    """Scrub a query string, header-like text or any free text."""
    text = text[:MAX_INPUT_CHARS]
    text = _PAIR.sub(lambda match: _scrub_pair(match, is_attack), text)
    return _generic(text)[:MAX_STORED_CHARS]


def scrub_body(body: str, is_attack: IsAttack = _by_rules) -> str:
    """Scrub a request body: JSON is cleaned field by field, anything else as text."""
    body = body[:MAX_INPUT_CHARS]
    try:
        document = json.loads(body)
        return json.dumps(_scrub_json(document, is_attack), separators=(",", ":"))[:MAX_STORED_CHARS]
    except (ValueError, RecursionError):  # not JSON, or nested too deeply to walk: scrub it as text
        return scrub_text(body, is_attack)


def _scrub_pair(match: re.Match, is_attack: IsAttack) -> str:
    name, value = match.group("name"), match.group("value")
    if _SENSITIVE_NAME.search(name) and not is_attack(value):
        return f"{name}={REDACTED}"
    return match.group(0)


def _scrub_json(node: Any, is_attack: IsAttack, sensitive: bool = False) -> Any:
    if isinstance(node, dict):
        return {key: _scrub_json(value, is_attack, bool(_SENSITIVE_NAME.search(str(key)))) for key, value in node.items()}
    if isinstance(node, list):
        return [_scrub_json(item, is_attack, sensitive) for item in node]
    if isinstance(node, str):
        return _generic(node) if not sensitive or is_attack(node) else REDACTED
    return REDACTED if sensitive and node is not None else node


def _generic(text: str) -> str:
    for pattern, replacement in _GENERIC:
        text = pattern.sub(replacement, text)
    return text
