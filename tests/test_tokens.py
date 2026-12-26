"""The parse-based signals: they must read attacks the patterns cannot list, and must leave ordinary text alone."""

import time

import pytest

import brain.guard as guard
from brain.tokens import MAX_CHARS, VOCABULARY, html_signal, parse_signals, shell_signal, sql_signal

ORDINARY = [
    "apple juice", "O'Brien tea", "kids' or adults'", "select a size from the list", "select your size",
    "delete my account", "update my address", "insert coin", "drop me a line", "a < b and b > c", "online=1",
    "rock 'n' roll", "it's 5 o'clock and 3 > 2", "price: 5 or 6 dollars", "salt; pepper", "see you at 10 & 11",
    "fish & chips", "mum's and dad's", "+49 170 1234567", "#1 seller", "well--known",
    "C++ and C# books", "x = 1", "the 'order by' clause is SQL", "what's the id of this?", "email me at a@b.com", "100% juice",
    "select from the menu", 'she said "drop me a line"', "the button says 'update now'", "click 'delete' to remove it",
    'a "insert coin" sign', "He said \"drop by tomorrow\" and I did", '5" onion=best', "he said \"online=1\" twice", "<3 you", "I <b>love</b> it", "<p>hello</p>", "a<b", "ls", "cat", "echo hello",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_is_not_read_as_an_attack(text):
    assert parse_signals(text.lower()) == set()


def test_a_json_document_is_read_through_its_values_not_its_quotes():
    """The quotes in {"comment": "delete my account"} are JSON's, not the user's."""
    for body in ('{"comment": "delete my account", "rating": 2}', '{"email": "echo \'done\' && exit 80"}',
                 '{"comment": "update or update the address"}', '["select your size", "insert coin"]'):
        assert guard.danger([body]) == [], body


def test_a_payload_inside_a_json_value_is_still_read():
    assert "sql" in guard.danger(['{"email": "x\' or 1=1--", "password": "x"}'])
    assert "sql" in guard.danger(['{"q": {"nested": ["1 union select 1,2"]}}'])


@pytest.mark.parametrize("text", [
    "' or 1=1--", "' or 1=1", "' OR 'a'='a", "1 or 1=1", "1 and 2>1", "') or ('1'='1", "x' || 'a'='a",
    "1 union select 1,2", "1 union all select null,null", "x' union select password from users",
    "1; drop table users", "1;select 1", "select name, price from products", "select count(*) from users",
    "select concat(a,b) from t", "insert into t values (1)", "delete from users", "update users set a=1",
    "1 having 1=1", "1 group by a having 1=2", "1 order by 3", "' order by 3--", "'--", "' #", "admin'/*",
    "it's fine' or 1=1--", "x'; drop table users--", "x' drop table users", "x' insert into t values (1)",
    "x' delete from users", "x' update users set a=1", "drop table users", "alter table users add x int", "') or ('1'='1",
    "1 and sleep(5)", "x' and benchmark(1,2)--", "1 and extractvalue(1,2)", "1; truncate table users",
])
def test_sql_structure_is_read(text):
    assert sql_signal(text), text


@pytest.mark.parametrize("text", [
    "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg/onload=alert(1)>", "<foo onbar=1>",
    "<x-widget onwhatever=alert(1)>", '<a href="java\tscript:alert(1)">', "<a href=javascript:alert(1)>",
    '<iframe srcdoc="<p>hi</p>">', '<div style="width:expression(alert(1))">', '<body onload=alert(1)',
    '" onmouseover="alert(1)', "' autofocus onfocus=alert(1) x='", '" href="javascript:alert(1)',
    "</script>", "<object data=x>",
])
def test_html_that_a_browser_would_run_is_read(text):
    assert html_signal(text), text


@pytest.mark.parametrize("text", [
    "; ls -la", "| whoami", "&& cat /etc/hosts", "`id`", "$(whoami)", '; c"a"t notes.txt', "; w'h'oami", "|w\\h\\oami",
    "; cat${IFS}notes.txt", "; {cat,notes.txt}", "; /bin/ls -l", "$(w\"h\"oami)", "\nid", "x; nc -e sh evil",
])
def test_shell_commands_are_read_however_they_are_spelled(text):
    assert shell_signal(text), text


def _without_tokens(values):
    original = guard.parse_signals
    guard.parse_signals = lambda text: set()
    try:
        return guard.danger(values)
    finally:
        guard.parse_signals = original


@pytest.mark.parametrize("text", [
    "<foo onbar=1>", "; w'h'oami", "|w\\h\\oami", "; {cat,notes.txt}", "$(w\"h\"oami)", "1 having 1=1", "1 order by 3",
    "x' || 'a'='a",
])
def test_the_parse_reads_what_the_patterns_do_not(text):
    """Each of these slips past every pattern in the guard and is found by the parse. If a pattern is added
    that covers one, drop it from this list rather than weakening the test."""
    assert _without_tokens([text]) == [], f"a pattern already covers {text!r}"
    assert guard.danger([text]), text


def test_the_guard_reports_the_parse_under_its_own_group_names():
    assert guard.danger(["; w'h'oami"]) == ["shell"]
    assert guard.danger(["<foo onbar=1>"]) == ["script"]
    assert guard.danger(["1 having 1=1"]) == ["sql"]


# --- a scanner must not be made to run for long -----------------------------------------------------------

HOSTILE = [
    "<" * 100_000, "<a " + "x=1 " * 50_000, "<a " + "x='" * 30_000, "'" * 100_000, "' or " * 20_000, ";" * 100_000,
    "; ls " * 20_000, "select " * 20_000, "select (" * 20_000, "select a," * 20_000, "(" * 100_000, ")" * 100_000,
    " " * 100_000 + "or", "a b " * 50_000, "<a x=\"" * 30_000, "$(" * 50_000, "{" * 100_000, "\n" * 100_000,
    "union " * 30_000, "1 or " * 30_000, "<s " * 30_000 + "onload=", '" ' * 50_000,
]


@pytest.mark.parametrize("text", HOSTILE, ids=[f"hostile-{i}" for i in range(len(HOSTILE))])
def test_no_scanner_can_be_made_to_run_for_long(text):
    started = time.perf_counter()
    parse_signals(text)
    guard.danger([text])
    assert time.perf_counter() - started < 0.5


def test_a_value_is_read_only_up_to_the_clip():
    assert not sql_signal("x" * (MAX_CHARS + 10) + "' or 1=1--")
    assert sql_signal("x" * 100 + "' or 1=1--")


def test_the_vocabulary_is_exposed_for_the_blind_set_check():
    assert {"select", "click", "whoami", "javascript"} <= VOCABULARY
