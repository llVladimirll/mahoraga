"""The prototype-pollution rule: a key or path that reaches an object's prototype is never ordinary input."""

import json

import pytest

from brain.eyes import body_parts
from brain.rules import match_request
from tests.test_brain_gate import settings  # noqa: F401  (fixture)
from tests.test_decoy_routing import UPSTREAM_BODY, Rig

BODY_ATTACKS = [
    '{"__proto__": {"admin": true}}',
    '{"user": {"profile": {"__proto__": {"role": "admin"}}}}',                       # deep in the document
    '[{"name": "x"}, {"__proto__": {"x": 1}}]',                                       # inside a list
    '{"\\u005f\\u005fproto\\u005f\\u005f": {"x": 1}}',                                 # the key written with unicode escapes
    '{"__PROTO__": {"x": 1}}',
    '{"constructor": {"prototype": {"admin": true}}}',                                # the way round a filter on __proto__
    '{"a": {"CONSTRUCTOR": {"Prototype": {"x": 1}}}}',
    '{"path": "__proto__.polluted", "value": 1}',                                     # a path handed to a set() helper
    '{"path": "a.constructor.prototype.polluted", "value": 1}',
    '{"filter": "{\\"constructor\\": {\\"prototype\\": {\\"x\\": 1}}}"}',                  # JSON inside a JSON string
    "__proto__[admin]=true&name=x",                                                    # a form body
    "constructor[prototype][admin]=true",
]

HARMLESS = [
    '{"jobTitle": "constructor"}',
    '{"constructor": "Toyota", "model": "Corolla"}',
    '{"constructor": {"name": "Ferrari", "country": "Italy"}}',
    '{"prototype": {"version": 2}, "name": "chair"}',
    '{"comment": "I wrote a constructor, and my prototype works"}',
    '{"comment": "Object.prototype is shared by every object"}',
    '{"comment": "the constructor of the class and its prototype chain"}',
    '{"proto": 1, "__init__": 2, "protocol": "https", "prototypes": ["a", "b"]}',
    "constructor=Ferrari&prototype=v2",
    "q=constructor prototype",
    "q=constructor.prototypes",             # a different property, not `prototype`
    "q=reconstructor.prototype",            # a different identifier, not `constructor`
    '{"constructor": ["prototype"]}',       # the words side by side, not nested as keys
]


@pytest.mark.parametrize("body", BODY_ATTACKS)
def test_a_pollution_body_is_refused(body):
    rule = match_request("/api/Feedbacks", "", body_parts(body))
    assert rule is not None and rule.id == "prototype-pollution", body


@pytest.mark.parametrize("body", HARMLESS)
def test_the_words_constructor_and_prototype_alone_are_ordinary(body):
    assert match_request("/api/Feedbacks", "", body_parts(body)) is None, body


@pytest.mark.parametrize("query", ["__proto__[admin]=true", "constructor.prototype.x=1", "a[constructor][prototype][b]=1", "%5f%5fproto%5f%5f.x=1"])
def test_a_pollution_query_is_refused(query):
    assert match_request("/rest/products/search", query, []).id == "prototype-pollution", query


def test_ordinary_documents_are_inspected_exactly_as_before():
    """Only the one dangerous nesting adds anything to what a rule reads: every key and every string, nothing more."""
    document = {"a": {"b": ["x", {"c": "y"}]}, "constructor": {"name": "n"}, "prototype": 1, "n": 3}
    assert sorted(body_parts(json.dumps(document))) == ["a", "b", "c", "constructor", "n", "n", "name", "prototype", "x", "y"]


def test_the_dangerous_nesting_adds_one_piece_of_text():
    assert "constructor.prototype" in body_parts('{"constructor": {"prototype": {"x": 1}}}')
    assert "constructor.prototype" not in body_parts('{"constructor": {"proto": {"x": 1}}}')
    assert "constructor.prototype" not in body_parts('{"constructor": "prototype"}')
    assert "constructor.prototype" not in body_parts('{"a": {"constructor": 1}, "b": {"prototype": 2}}')  # not nested in each other


# --- in the Gate -------------------------------------------------------------------------------------------------

def post(rig: Rig, body: str):
    return rig.client.post("/api/Feedbacks", content=body, headers={"Content-Type": "application/json"})


def test_the_gate_blocks_pollution_in_a_json_body_and_logs_it(settings):  # noqa: F811
    with Rig(settings, mode="off", brain_mode="shadow") as rig:
        assert post(rig, '{"__proto__": {"isAdmin": true}}').status_code == 403
        assert post(rig, '{"constructor": {"prototype": {"isAdmin": true}}}').status_code == 403
    assert rig.upstream.paths == []
    assert rig.rows()[:2] == [("prototype-pollution", "blocked", None)] * 2


def test_the_gate_lets_harmless_documents_with_those_words_through(settings):  # noqa: F811
    with Rig(settings, mode="off", brain_mode="shadow") as rig:
        for body in HARMLESS[:8]:
            assert post(rig, body).text == UPSTREAM_BODY, body
    assert rig.rows() == []
