"""Tests for Eyes: normalisation tricks and numeric features."""

import pytest

from brain.eyes import (
    FEATURE_NAMES,
    MAX_DECODE_ROUNDS,
    extract_features,
    normalise,
    body_parts,
    normalise_detailed,
    request_text,
    shannon_entropy,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("UnIoN SeLeCt", "union select"),  # mixed case
        ("%3Cscript%3E", "<script>"),  # percent-encoding
        ("%253Cscript%253E", "<script>"),  # double encoding
        ("%25253Cscript%25253E", "<script>"),  # triple encoding
        ("&lt;script&gt;", "<script>"),  # HTML entities
        ("&#x3c;script&#62;", "<script>"),  # numeric entities
        ("\uff1cscript\uff1e", "<script>"),  # full-width characters
        ("java\u200bscript:", "javascript:"),  # zero-width space
        ("<scr%00ipt>", "<script>"),  # null byte
        ("union/**/select", "union select"),  # comment as whitespace
        ("/*!50000union*/ select", "union select"),  # MySQL version comment
        ("union%0aselect", "union select"),  # newline as whitespace
        ("union\t\t  select", "union select"),  # tabs and runs of spaces
        ("union+select", "union select"),  # '+' as space
    ],
)
def test_evasions_are_undone(raw, expected):
    assert normalise(raw) == expected


@pytest.mark.parametrize("raw", ["apple juice", "O'Brien", "a@b.com", "/rest/products/search", "100% juice"])
def test_ordinary_text_survives(raw):
    assert normalise(raw) == raw.lower()


def test_normalising_twice_changes_nothing():
    for raw in ["%253Cscript%253E", "UNION/**/SELECT", "&lt;b&gt;", "plain"]:
        once = normalise(raw)
        assert normalise(once) == once


def test_decode_rounds_are_counted():
    assert normalise_detailed("hello").decode_rounds == 0
    assert normalise_detailed("%41").decode_rounds == 1
    assert normalise_detailed("%2541").decode_rounds == 2


def test_deep_encoding_is_capped_not_endless():
    raw = "a"
    for _ in range(30):
        raw = raw.replace("%", "%25") + "%41"
    assert normalise_detailed(raw).decode_rounds == MAX_DECODE_ROUNDS


def test_removed_comments_are_counted():
    assert normalise_detailed("a/**/b/* x */c").comments == 2


def test_request_text_joins_normalised_parts():
    assert request_text("/Search", "q=%3CB%3E", "A  B") == "/search | q=<b> | a b"


def test_features_match_their_names():
    features = extract_features("q=apple")
    assert len(features) == len(FEATURE_NAMES)
    assert all(isinstance(value, float) for value in features)


def test_attack_text_scores_higher_than_normal_text():
    names = {name: index for index, name in enumerate(FEATURE_NAMES)}
    normal = extract_features("q=apple juice&page=2")
    sqli = extract_features("q=1' UNION SELECT password FROM users WHERE 1=1 OR 'a'='a")
    xss = extract_features("q=<script>alert(document.cookie)</script>")
    assert sqli[names["sql_words"]] > normal[names["sql_words"]] == 0
    assert sqli[names["boolean_exprs"]] >= 1
    assert xss[names["script_words"]] >= 2
    assert extract_features("../../etc/passwd")[names["traversals"]] == 2


def test_encoding_shows_up_in_features():
    names = {name: index for index, name in enumerate(FEATURE_NAMES)}
    features = extract_features("%253Cscript%253E")
    assert features[names["decode_rounds"]] == 2
    assert features[names["percent_ratio"]] > 0


def test_empty_input_gives_zeros_not_errors():
    assert extract_features("") == [0.0] * len(FEATURE_NAMES)


def test_entropy():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_json_bodies_are_read_through_their_values():
    assert sorted(body_parts('{"comment": "#1 best juice", "rating": 5}')) == ["#1 best juice", "comment", "rating"]
    assert "' OR 1=1--" in body_parts('{"user": {"email": ["\' OR 1=1--"]}}')


def test_non_json_bodies_are_inspected_as_is():
    assert body_parts("a=b&c=d") == ["a=b&c=d"]
    assert body_parts('{"broken": ') == ['{"broken": ']
    assert body_parts("[]") == ["[]"]
    assert body_parts("123") == ["123"]


def test_deeply_nested_json_is_inspected_as_text_not_a_crash():
    """json.loads raises RecursionError (not ValueError) on 5000 nested arrays; that once crashed the Gate."""
    nested = "[" * 5000 + "]" * 5000
    assert body_parts(nested) == [nested]
    objects = '{"a":' * 200_000 + "1" + "}" * 200_000
    assert body_parts(objects) == [objects]
