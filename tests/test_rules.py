"""Tests for keyword rules and their light normalisation."""

import pytest

from brain.eyes import normalise
from brain.rules import match_rules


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
        # evasions that only the full Eyes normaliser undoes
        ("q=&lt;script&gt;alert(1)", "xss-script-tag"),
        ("q=\uff1cscript\uff1ealert(1)", "xss-script-tag"),
        ("q=java\u200bscript:alert(1)", "xss-javascript-uri"),
        ("q=<scr%00ipt>alert(1)", "xss-script-tag"),
        ("q=1 /*!50000union*/ select 1", "sqli-union-select"),
        ("q=1 union%0aselect 1", "sqli-union-select"),
        ("file=%252e%252e%252fetc%252fpasswd", "path-traversal"),
        ("file=/etc/passwd", "path-traversal-absolute"),
        ("file=file:///etc/shadow", "path-traversal-absolute"),
        ("/rest/products//proc/self/environ/reviews", "path-traversal-absolute"),
        ("file=/PROC/SeLf/ENVirOn", "path-traversal-absolute"),
        ("page=php://filter/convert.base64-encode/resource=index.php", "path-traversal-absolute"),
        ("path=C:\\windows\\system32\\drivers\\etc\\hosts", "path-traversal-absolute"),
        ("f=%2Fvar%2Flog%2Fauth.log", "path-traversal-absolute"),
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
        "/assets/public/images/products/etcetera.jpg",
        "q=process self help",
        "q=windows 11 manual",
        "q=profile and file transfer",
        "redirect=https://example.com/home",
        "q=log in",
    ],
)
def test_normal_traffic_is_not_matched(benign):
    assert match_rules(benign) is None


def test_rules_use_the_eyes_normaliser():
    assert normalise("A%2f**%2fB%2520C") == "a b c"
