"""Keyword/pattern rules: instant checks for well-known attack shapes.

Rules are generic and public; they carry no tuned thresholds. Text is
normalised by Eyes first, so encodings and obfuscation do not hide a payload.
"""

import re
from dataclasses import dataclass

from brain.eyes import normalise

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
    _rule(
        "path-traversal-absolute",
        r"(?:^|[^\w])(?:/etc/(?:passwd|shadow|group|sudoers)|/proc/(?:self|\d+)\b|/root/\.ssh"
        r"|/var/log/|/windows/(?:win\.ini|system32)|boot\.ini)"
        r"|\b(?:file|php|phar|expect|gopher)://|\b[a-z]:[\\/]+windows",
    ),
)


def match_rules(*parts: str) -> Rule | None:
    """Return the first rule matched by any of ``parts`` (path, query, body...)."""
    for part in parts:
        text = normalise(part[:MAX_INSPECTED_CHARS])
        for rule in RULES:
            if rule.pattern.search(text):
                return rule
    return None
