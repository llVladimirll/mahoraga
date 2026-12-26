"""Eyes: turn raw request text into a normalised form and numeric features.

Attackers hide payloads behind encodings, odd casing, comments and Unicode
tricks. ``normalise`` undoes those tricks so rules and models always see the
same canonical text. ``extract_features`` summarises that text as numbers.
"""

import html
import json
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from urllib.parse import unquote_plus

MAX_DECODE_ROUNDS = 5

_VERSION_COMMENT = re.compile(r"/\*!\d*")  # MySQL /*!50000 union */ executes its content
_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class Normalised:
    """Canonical text plus what had to be undone to get there."""

    text: str
    decode_rounds: int  # more than 1 means the input was encoded more than once
    comments: int  # SQL-style comments that were removed
    line_breaks: int = 0  # CR/LF characters in the decoded text (before whitespace is collapsed)


def _decode_once(text: str) -> str:
    return html.unescape(unquote_plus(text))


def _drop_invisible(text: str) -> str:
    """Remove control and zero-width characters, keeping ordinary whitespace."""
    return "".join(
        ch for ch in text if ch.isspace() or unicodedata.category(ch) not in ("Cc", "Cf")
    )


def normalise_detailed(text: str) -> Normalised:
    """Decode, de-obfuscate and lowercase ``text``."""
    rounds = 0
    while rounds < MAX_DECODE_ROUNDS:
        decoded = _decode_once(text)
        if decoded == text:
            break
        text, rounds = decoded, rounds + 1

    text = unicodedata.normalize("NFKC", text)  # full-width '＜' becomes '<'
    text = _drop_invisible(text)
    line_breaks = text.count("\r") + text.count("\n")

    text, versioned = _VERSION_COMMENT.subn(" ", text)
    text, plain = _COMMENT.subn(" ", text)
    text = text.replace("*/", " ")
    text = _WHITESPACE.sub(" ", text).strip().lower()
    return Normalised(text, rounds, versioned + plain, line_breaks)


def normalise(text: str) -> str:
    """Canonical lowercase text, with encodings, comments and tricks removed."""
    return normalise_detailed(text).text


def request_text(path: str, query: str, body: str) -> str:
    """One string for rules and models: path, query and body, normalised separately."""
    return " | ".join(normalise(part) for part in (path, query, body))


def _prototype_paths(document: dict) -> list[str]:
    """``constructor.prototype`` for each ``{"constructor": {"prototype": ...}}``.

    A rule reads one part at a time, and JSON keys are separate parts, so this nesting (the way to reach an object's
    prototype when ``__proto__`` is filtered) would otherwise never appear as one piece of text. Nothing else is added,
    so ordinary documents are inspected exactly as before.
    """
    return ["constructor.prototype" for key, value in document.items()
            if str(key).lower() == "constructor" and isinstance(value, dict) and any(str(k).lower() == "prototype" for k in value)]


def body_parts(body: str) -> list[str]:
    """What to inspect in a request body.

    A JSON body is inspected through its keys and string values, not its raw
    text: the quotes that delimit JSON strings are not part of what the user
    typed, and would otherwise look like a quote followed by a comment marker.
    Anything that is not JSON is inspected as it is.
    """
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):  # not JSON, or nested too deeply to parse: inspect it as text
        return [body]
    parts: list[str] = []
    stack = [document]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            parts.extend(str(key) for key in item)
            parts.extend(_prototype_paths(item))
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return parts or [body]


def request_features(path: str, query: str, body: str) -> list[float]:
    """Numeric features for a whole request (the raw parts joined, then summarised)."""
    return extract_features(f"{path}?{query} {body}")


# --- numeric features -------------------------------------------------------

_SQL_WORDS = re.compile(
    r"\b(select|union|insert|update|delete|drop|sleep|benchmark|information_schema"
    r"|having|waitfor|exec|concat|char)\b"
)
_BOOLEAN_EXPR = re.compile(r"\b(or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+")
_SCRIPT_WORDS = re.compile(
    r"(<\s*/?\s*script|javascript:|\bon\w+\s*=|\balert\s*\(|\beval\s*\(|document\.\w+|<\s*iframe)"
)
_TRAVERSAL = re.compile(r"\.\.[/\\]")
_SHELL_META = re.compile(r"[;|&`$]")

FEATURE_NAMES: tuple[str, ...] = (
    "length",
    "special_ratio",
    "digit_ratio",
    "upper_ratio",
    "percent_ratio",
    "entropy",
    "decode_rounds",
    "comments",
    "sql_words",
    "boolean_exprs",
    "script_words",
    "traversals",
    "shell_meta",
    "quotes",
)


def shannon_entropy(text: str) -> float:
    """Bits of entropy per character (0 for empty or constant text)."""
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def _ratio(count: int, total: int) -> float:
    return count / total if total else 0.0


def extract_features(raw: str) -> list[float]:
    """Numeric summary of ``raw``, in the order of ``FEATURE_NAMES``."""
    norm = normalise_detailed(raw)
    text = norm.text
    return [
        float(len(text)),
        _ratio(sum(not (c.isalnum() or c.isspace()) for c in text), len(text)),
        _ratio(sum(c.isdigit() for c in text), len(text)),
        _ratio(sum(c.isupper() for c in raw), len(raw)),
        _ratio(raw.count("%"), len(raw)),
        shannon_entropy(text),
        float(norm.decode_rounds),
        float(norm.comments),
        float(len(_SQL_WORDS.findall(text))),
        float(len(_BOOLEAN_EXPR.findall(text))),
        float(len(_SCRIPT_WORDS.findall(text))),
        float(len(_TRAVERSAL.findall(text))),
        float(len(_SHELL_META.findall(text))),
        float(text.count("'") + text.count('"')),
    ]
