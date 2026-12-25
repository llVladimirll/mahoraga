"""Turn a family of confirmed attacks into instant rules, and test them before they go live.

A rule is built from the token sequences that most of a family shares, so it catches the next
variation of that attack, not just the exact requests seen. Rules are literal text joined by
``\\s*`` (see ``brain.learned``): never a regex the Wheel could get wrong.

Nothing is activated until it passes the safety check: it must match **none** of the normal
traffic corpus (generated normal requests plus real decoyed requests never confirmed hostile).
One normal request matched is enough to reject it. The check is only as good as that corpus:
this is why rules also expire, and why a turn can add only a few.
"""

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

from brain.learned import compile_learned
from brain.rules import match_request
from wheel.config import WheelSettings
from wheel.confirm import Sample
from wheel.families import has_payload, inspection_strings

TOKEN = re.compile(r"\w+|[^\w\s]")
MAX_TOKENS = 300  # per inspected string
MAX_NGRAM = 6
MIN_CHARS = 6  # non-space characters a rule needs
TRIES = 25  # candidates tried per rule before giving up
# A rule must contain at least one of these, or "..": plain words and paths appear in every
# normal request. ("=" and "&" are absent on purpose: every query string has them.)
SUSPICIOUS = frozenset("'\"<>;|$`(){}[]\\*%~^!")


@dataclass(frozen=True)
class LearnedRule:
    """A rule the Wheel built and that passed the safety check."""

    id: str
    pattern: str
    family_size: int
    covers: int  # family members this rule matches


@dataclass
class Outcome:
    """What happened to one family."""

    rules: list[LearnedRule]
    rejected: str | None = None  # why no rule was made, if none was


def rule_id(pattern: str) -> str:
    """Stable id: the same pattern always gets the same id, so re-learning refreshes the rule."""
    return "f-" + hashlib.blake2b(pattern.encode(), digest_size=5).hexdigest()


def build_for_family(family: list[Sample], normal: list[list[str]], settings: WheelSettings) -> Outcome:
    """Build up to ``max_rules_per_family`` safe rules that together cover most of the family.

    ``Outcome.rejected`` says why a family produced nothing: ``too-small`` (not enough usable
    requests), ``no-shared-pattern`` (nothing specific enough in common) or
    ``matches-normal-traffic`` (every candidate would also block normal requests).
    """
    texts = [inspection_strings(m.path, m.query, m.body) for m in family if has_payload(m)]
    texts = [t for t in texts if t and match_request(t[0], "", t[1:]) is None]  # fixed rules cover the rest
    if len(texts) < settings.min_family_size:
        return Outcome([], "too-small")
    rules: list[LearnedRule] = []
    remaining = texts
    while remaining and len(rules) < settings.max_rules_per_family:
        found = _best_rule(remaining, normal, settings)
        if isinstance(found, str):
            if not rules:
                return Outcome([], found)
            break
        pattern, covered = found
        rules.append(LearnedRule(rule_id(pattern), pattern, len(texts), len(covered)))
        remaining = [t for i, t in enumerate(remaining) if i not in covered]
        if len(remaining) < 2:
            break
    return Outcome(rules)


def _best_rule(
    texts: list[list[str]], normal: list[list[str]], settings: WheelSettings
) -> tuple[str, set[int]] | str:
    """The best safe pattern for ``texts`` and the indexes it matches, or the reason there is none."""
    needed = max(2, math.ceil(settings.min_coverage * len(texts)))
    unsafe = False
    for tokens in _candidates(texts, needed):
        pattern = r"\s*".join(re.escape(token) for token in tokens)
        rule = compile_learned("probe", pattern)
        if rule is None:
            continue
        if _matches_normal(rule.pattern, normal):
            unsafe = True
            continue
        covered = {i for i, strings in enumerate(texts) if any(rule.pattern.search(s) for s in strings)}
        if len(covered) >= needed:
            return pattern, covered
    return "matches-normal-traffic" if unsafe else "no-shared-pattern"


def _candidates(texts: list[list[str]], needed: int):
    """Token sequences shared by at least ``needed`` texts, best first: widest, then most specific."""
    counts: Counter[tuple[str, ...]] = Counter()
    for strings in texts:
        found: set[tuple[str, ...]] = set()
        for string in strings:
            tokens = TOKEN.findall(string)[:MAX_TOKENS]
            for size in range(1, MAX_NGRAM + 1):
                found.update(tuple(tokens[i:i + size]) for i in range(len(tokens) - size + 1))
        counts.update(found)
    usable = [(tokens, n) for tokens, n in counts.items() if n >= needed and _qualifies(tokens)]
    usable.sort(key=lambda item: (-item[1], -len(item[0]), -sum(map(len, item[0])), item[0]))
    for tokens, _ in usable[:TRIES]:
        yield tokens


def _qualifies(tokens: tuple[str, ...]) -> bool:
    joined = "".join(tokens)
    if len(joined) < MIN_CHARS:
        return False
    return ".." in joined or any(char in SUSPICIOUS for char in joined)


def _matches_normal(pattern: re.Pattern[str], normal: list[list[str]]) -> bool:
    return any(pattern.search(string) for strings in normal for string in strings)
