"""Tests for keyword rules and their light normalisation."""

import pytest

from brain.rules import match_rules, normalise


@pytest.mark.parametrize(
    ("payload", "rule_id"),
    [
        ("q=1' UNION SELECT email,password FROM users--", "sqli-union-select"),
        ("q=1'/**/UNION/**/SELECT/**/1", "sqli-union-select"),
        ("q=' OR '1'='1", "sqli-tautology"),
        ("id=1' --", "sqli-comment-tail"),
        ("q=1;SELECT SLEEP(5)", "sqli-time-based"),
        ("q=<script>alert(1)</script>", "xss-script-tag"),
        ("q=%3CScRiPt%3Ealert(1)", "xss-script-tag"),
        ("q=%253Cscript%253E", "xss-script-tag"),
        ("q=<img src=x onerror=alert(1)>", "xss-event-handler"),
        ("q=javascript:alert(1)", "xss-javascript-uri"),
        ("file=../../etc/passwd", "path-traversal"),
        ("file=%2e%2e%2fetc%2fpasswd", "path-traversal"),
        ("host=1;cat /etc/passwd", "cmd-injection"),
    ],
)
def test_attacks_are_matched(payload, rule_id):
    rule = match_rules(payload)
    assert rule is not None and rule.id == rule_id


@pytest.mark.parametrize(
    "benign",
    [
        "/rest/products/search",
        "q=apple juice",
        "q=select your size",
        "q=rock & roll",
        "email=a@b.com&password=hunter2",
        "/assets/i18n/en.json",
        "q=O'Brien",
    ],
)
def test_normal_traffic_is_not_matched(benign):
    assert match_rules(benign) is None


def test_normalise_decodes_and_strips_comments():
    assert normalise("A%2f**%2fB%2520C") == "a b c"
