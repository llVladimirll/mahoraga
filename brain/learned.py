"""What a learned rule may look like. Shared by the Wheel (writes them) and the Gate (applies them).

Learned rules cross a trust boundary: they are stored in Redis and applied to every request. So
the Gate never trusts what it reads: a pattern is accepted only if it is built from literal
text and the single construct ``\\s*`` (any whitespace). There are no groups, alternation,
character classes or other quantifiers, so a learned rule cannot be slow or catastrophic.
"""

import re

from brain.rules import Rule

MAX_PATTERN_CHARS = 500
MIN_LITERAL_CHARS = 4
RULE_PREFIX = "wheel:"

# literal characters, an escaped non-alphanumeric character, or exactly "\s*"
_GRAMMAR = re.compile(r"(?:\\s\*|\\[^A-Za-z0-9]|[^\\^$.*+?{}()|\[\]])+")


def compile_learned(family_id: object, pattern: object) -> Rule | None:
    """A ready-to-use Rule, or None if the id or pattern is not acceptable."""
    if not isinstance(family_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", family_id):
        return None
    if not isinstance(pattern, str) or not 0 < len(pattern) <= MAX_PATTERN_CHARS:
        return None
    if not _GRAMMAR.fullmatch(pattern):
        return None
    literals = pattern.replace("\\s*", "")
    if len(literals.replace("\\", "").strip()) < MIN_LITERAL_CHARS:
        return None  # too little text to be a rule: it would match far too much
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None
    if compiled.search(""):
        return None
    return Rule(f"{RULE_PREFIX}{family_id}", compiled)
