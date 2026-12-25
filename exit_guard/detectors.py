"""Leak detectors for response bodies.

Each detector is a small pure function. None of them returns or logs the
matched data: they only say *whether* something leaked.
"""

import json
import re
from typing import Any

# The lookbehind lets a match start only at the first character of a run. Without it, a long run with no "@"
# (a base64 blob, say) is retried from every position, which is quadratic and stalls the whole Gate.
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")

BCRYPT = re.compile(r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}")
# A long hex string is only a password hash when its key says so (an ID or
# ETag is also hex).
HASH_FIELD = re.compile(
    r"""["']?(?:password|passwd|pwd|pass|hash|secret)["']?\s*[:=]\s*["']?[0-9a-fA-F]{32,128}\b""",
    re.IGNORECASE,
)

# Known card prefixes and lengths, to avoid matching timestamps and other numbers.
CARD = re.compile(
    r"(?<![\d-])"
    r"(?:4\d{12}(?:\d{3}){0,2}"  # Visa 13/16/19
    r"|5[1-5]\d{14}|2(?:2[2-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}"  # Mastercard
    r"|3[47]\d{13}"  # American Express
    r"|6(?:011|5\d\d)\d{12})"  # Discover
    r"(?![\d-])"
)

MAX_JSON_DEPTH = 20


def luhn_valid(number: str) -> bool:
    """Luhn checksum used by payment card numbers."""
    total = 0
    for index, char in enumerate(reversed(number)):
        digit = int(char)
        if index % 2 == 1:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def count_emails(text: str) -> int:
    """Number of distinct email addresses in ``text``."""
    return len({match.lower() for match in EMAIL.findall(text)})


def has_password_hash(text: str) -> bool:
    return bool(BCRYPT.search(text) or HASH_FIELD.search(text))


def has_card_number(text: str) -> bool:
    return any(luhn_valid(match) for match in CARD.findall(text))


def largest_row_set(value: Any, depth: int = 0) -> int:
    """Size of the biggest list of JSON objects anywhere inside ``value``."""
    if depth > MAX_JSON_DEPTH:
        return 0
    if isinstance(value, list):
        rows = sum(1 for item in value if isinstance(item, dict))
        return max([rows, *(largest_row_set(item, depth + 1) for item in value)])
    if isinstance(value, dict):
        return max([0, *(largest_row_set(item, depth + 1) for item in value.values())])
    return 0


def count_rows(text: str) -> int:
    """Rows in the biggest object list of a JSON document (0 if not JSON)."""
    try:
        return largest_row_set(json.loads(text))
    except ValueError:
        return 0
