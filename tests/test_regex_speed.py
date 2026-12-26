"""Regular expressions on the request and response path must stay linear on hostile input.

Everything runs on the Gate's single event loop, so one pattern that backtracks quadratically lets a handful of
requests stall every other client. These inputs took one to four seconds before the patterns were fixed; the
limits below are loose (a slow CI machine is fine) yet far under that.
"""

import time

import pytest

from brain.rules import RULES, SECRET_FILE_RULE, match_request, match_rules
from exit_guard.detectors import count_emails
from gate.scrub import scrub_body, scrub_text

LIMIT_SECONDS = 0.4
HOSTILE = {
    "one long word": "x" * 200_000,
    "dots": "a." * 100_000,
    "ats": "a@" * 100_000,
    "equals": "=" * 200_000,
    "pairs": "k=v&" * 50_000,
    "base64-like": "QUJDREVGR0hJSktMTU5PUA" * 10_000,
    "open braces": "{" * 300_000,
    "open template braces": "{{" * 150_000,
    "angle percent": "<%" * 100_000,
    "token-ish": "abcdefghij." * 20_000,
    "path separators": "/;" * 100_000,
    "dots and slashes": "/." * 100_000,
    "dot folders": "/.git" * 40_000,
    "tildes": "a~" * 100_000,
    "extensions": "x.sql." * 40_000,
    "constructor words": "constructor" * 20_000,
    "constructor spaces": ("constructor" + " " * 1000) * 100,
    "constructor brackets": 'constructor"]["' * 20_000,
    "half a proto": "__proto_" * 40_000,
}


def took(function, text: str) -> float:
    start = time.perf_counter()
    function(text)
    return time.perf_counter() - start


@pytest.mark.parametrize("name", HOSTILE)
def test_rules_stay_fast_on_hostile_text(name):
    assert took(match_rules, HOSTILE[name]) < LIMIT_SECONDS


@pytest.mark.parametrize("name", HOSTILE)
def test_every_rule_pattern_stays_fast_on_hostile_text(name):
    """Each rule on its own: match_rules stops at the first hit, which can hide a slow pattern behind it."""
    for rule in (*RULES, SECRET_FILE_RULE):
        assert took(rule.pattern.search, HOSTILE[name]) < LIMIT_SECONDS, rule.id


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_path_is_judged_quickly(name):
    """The secret-file rule runs on every path, before the other rules, so it is the one a flood of long paths hits first."""
    assert took(lambda text: match_request(text, "", []), HOSTILE[name]) < LIMIT_SECONDS


@pytest.mark.parametrize("name", HOSTILE)
def test_scrubber_stays_fast_on_hostile_text(name):
    assert took(lambda t: scrub_text(t, lambda value: False), HOSTILE[name]) < LIMIT_SECONDS
    assert took(lambda t: scrub_body(t, lambda value: False), HOSTILE[name]) < LIMIT_SECONDS


@pytest.mark.parametrize("name", HOSTILE)
def test_exit_guard_email_count_stays_fast_on_hostile_text(name):
    assert took(count_emails, HOSTILE[name]) < LIMIT_SECONDS


def test_scrubber_survives_json_nested_too_deeply_to_parse():
    nested = "[" * 10_000
    assert isinstance(scrub_body(nested + "]" * 10_000), str)


def test_scrubber_still_redacts_what_it_redacted_before():
    out = scrub_text("user=bob&password=hunter2&token=abc&note=hello me@x.io", lambda v: False)
    assert out == "user=bob&password=[redacted]&token=[redacted]&note=hello [email]"


def test_the_email_detector_still_counts_distinct_addresses():
    assert count_emails("a.b@x.com, A.B@x.com, c@y.org and not-an-email") == 2
