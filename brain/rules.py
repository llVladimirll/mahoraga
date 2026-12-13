"""Keyword/pattern rules: instant checks for well-known attack shapes.

Rules are generic and public; they carry no tuned thresholds. The light
normalisation here is a stand-in that Phase 4 (Eyes) will replace.
"""

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

MAX_INSPECTED_CHARS = 65_536


@dataclass(frozen=True)
class Rule:
    """A named regex that flags one attack family."""

    id: str
    pattern: re.Pattern[str]


def _rule(rule_id: str, regex: str) -> Rule:
    return Rule(rule_id, re.compile(regex, re.IGNORECASE))


RULES: tuple[Rule, ...] = (
    _rule("sqli-union-select", r"union\s+(all\s+)?select"),
    _rule("sqli-tautology", r"['\"]\s*or\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+"),
    _rule("sqli-comment-tail", r"['\"]\s*(--|#|;\s*--)"),
    _rule("sqli-time-based", r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay"),
    _rule("xss-script-tag", r"<\s*/?\s*script"),
    _rule("xss-event-handler", r"\bon(error|load|click|mouseover|focus)\s*="),
    _rule("xss-javascript-uri", r"javascript\s*:"),
    _rule("path-traversal", r"\.\.[/\\]"),
    _rule("cmd-injection", r"[;|&`]\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b|\$\("),
)


def normalise(text: str) -> str:
    """Decode (twice, for double encoding), lowercase, and neutralise /**/ comments."""
    for _ in range(2):
        text = unquote_plus(text)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    return text.lower()


def match_rules(*parts: str) -> Rule | None:
    """Return the first rule matched by any of ``parts`` (path, query, body...)."""
    for part in parts:
        text = normalise(part[:MAX_INSPECTED_CHARS])
        for rule in RULES:
            if rule.pattern.search(text):
                return rule
    return None
