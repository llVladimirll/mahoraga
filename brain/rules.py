"""Keyword/pattern rules: instant checks for well-known attack shapes.

Rules are generic and public; they carry no tuned thresholds. Text is
normalised by Eyes first, so encodings and obfuscation do not hide a payload.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from brain.eyes import normalise, normalise_detailed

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
    _rule(  # server-side template injection: arithmetic or internals inside template braces
        "ssti",
        r"\{\{[^}{]{0,80}(?:\d+\s*[*+/-]\s*\d+|__\w+__|\bconfig\b|\bself\b|lipsum|cycler|joiner|namespace|\brequest\b)[^}]{0,80}\}\}"
        r"|[$#]\{\s*\d+\s*[*+/-]\s*\S+\s*\}|<%[=-]?[^%]{1,60}%>",
    ),
    _rule(  # Log4Shell and its obfuscated forms
        "log4shell",
        r"\$\{[^}]*(?:jndi|lower|upper|env|sys)\s*:|ndi\s*:\s*(?:ldaps?|rmi|dns|iiop)\s*:?//",
    ),
    _rule(  # MongoDB-style operators smuggled into a query or JSON value
        "nosql-operator",
        r"(?:^|[\[{\"'\s,])\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|not|nor)(?=$|[\"'\]\s:=,}])",
    ),
    _rule("ldap-injection", r"\*\)\(|\)\(\||\)\(&|\)\(\w+=|\(\|\(\w+=|\(&\(\w+="),
    _rule(
        "deserialization",
        r"(?<![a-z0-9+/])ro0ab[a-z0-9+/]{6,}|\b[oa]:\d+:\"?[\w\\]*\"?:\d+:\{|\baced0005|!!python/object|\bpickle\.loads?\b",
    ),
    _rule(  # code evaluated on the server
        "code-injection",
        r"\b(?:eval|passthru|popen|shell_exec|proc_open)\s*\(|\b(?:system|exec)\s*\(\s*['\"$]"
        r"|__import__\s*\(|\bbase64_decode\s*\(|\bos\.(?:system|popen)\b|\bsubprocess\.|<\?(?:php|=)"
        r"|\bchild_process\b|\bruntime\.getruntime\(\)",
    ),
    _rule(  # server-side request forgery: internal addresses and unusual URL schemes
        "ssrf",
        r"\bhttps?://(?:localhost|127\.|0\.0\.0\.0|\[::1?\]|169\.254\.|metadata\.google\.internal"
        r"|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)|\b(?:gopher|dict|ldaps?|jar|netdoc|tftp)://",
    ),
    _rule("xxe", r"<!(?:doctype|entity)\b|\bsystem\s+['\"]\s*(?:file|https?|ftp|php)://"),
)


def match_request(path: str, query: str, bodies: list[str], extra: Sequence[Rule] = ()) -> Rule | None:
    """Run every rule on a request.

    A line break in the path or query is always an attack (CRLF / header injection);
    in a body it is ordinary text, so only path and query are checked for it.
    ``extra`` are learned rules, tried only after the fixed ones.
    """
    for part in (path, query):
        if normalise_detailed(part[:MAX_INSPECTED_CHARS]).line_breaks:
            return CRLF_RULE
    return match_rules(path, query, *bodies, extra=extra)


CRLF_RULE = Rule("crlf-injection", re.compile(r"(?!)"))  # never matches text; used by match_request


def match_rules(*parts: str, extra: Sequence[Rule] = ()) -> Rule | None:
    """Return the first rule matched by any of ``parts`` (path, query, body...).

    Fixed rules win over ``extra`` (learned) rules, whichever part they match in.
    """
    texts = [normalise(part[:MAX_INSPECTED_CHARS]) for part in parts]
    for rules in (RULES, extra):
        for text in texts:
            for rule in rules:
                if rule.pattern.search(text):
                    return rule
    return None
