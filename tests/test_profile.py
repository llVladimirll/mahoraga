"""Per-field profiles: what is learned, what is checked, and what is never kept."""

import json
import random

import pytest

from brain.profile import (MIN_SAMPLES, Check, Observed, Profile, fields_of, infer, load_journeys, path_template)

LOGIN = "/rest/user/login"
SEARCH = "/rest/products/search"


def traffic(n: int = 60, seed: int = 1) -> list[Observed]:
    """A small shop: searches, logins, reviews and feedback, written by hand (not by the journey script)."""
    rng = random.Random(seed)
    words = ["apple", "juice", "banana smoothie", "gift card", "kids' mix", "fruit & veg", "cold-pressed", "100% orange"]
    rows = []
    for i in range(n):
        rows.append(Observed("GET", SEARCH, "q=" + rng.choice(words).replace(" ", "%20")))
        rows.append(Observed("POST", LOGIN, "", json.dumps({"email": f"user{i}@example.com", "password": f"S3cret-{rng.randint(1000, 9999)}!"})))
        rows.append(Observed("GET", f"/rest/products/{rng.randint(1, 40)}/reviews"))
        rows.append(Observed("POST", "/api/Feedbacks", "", json.dumps({"comment": rng.choice(words) + "!", "rating": rng.randint(1, 5)})))
        rows.append(Observed("GET", "/api/Products", "sort=" + rng.choice(("price", "name", "rating")), ""))
        rows.append(Observed("GET", "/"))  # a page: nothing for a profile to say
    return rows


@pytest.fixture(scope="module")
def profile() -> Profile:
    return Profile.learn(traffic())


# --- reading requests ------------------------------------------------------------------------------

def test_path_templates_turn_numbers_and_identifiers_into_variables():
    assert path_template("/rest/products/12/reviews") == ("/rest/products/{n}/reviews", [("3", "12")])
    assert path_template("/rest/track-order/5267-f73dcd000abcc353")[0] == "/rest/track-order/{id}"
    assert path_template("/api/Users")[0] == "/api/Users"
    assert path_template("/a/%31%32/b")[1] == [("2", "12")]  # an encoded number is still a number


def test_fields_come_from_the_query_json_and_form_bodies():
    _, found = fields_of("/x/7", "a=1&b=two%20words&c=", json.dumps({"who": {"first": "A", "tags": ["x", "y"]}, "ok": True, "none": None}))
    assert ("path", "2", "7") in found and ("query", "b", "two words") in found and ("query", "c", "") in found
    assert ("json", "who.first", "A") in found and ("json", "who.tags[]", "x") in found
    assert ("json", "ok", "true") in found and ("json", "none", "") in found
    assert fields_of("/x", "", "a=1&b=2")[1] == [("form", "a", "1"), ("form", "b", "2")]
    assert fields_of("/x", "", "just some text")[1] == [("raw", "", "just some text")]


def test_a_request_with_absurdly_many_fields_cannot_be_read():
    with pytest.raises(ValueError):
        fields_of("/x", "&".join(f"p{i}=1" for i in range(500)), "")
    deep = '{"a":' * 20 + "1" + "}" * 20
    with pytest.raises(ValueError):
        fields_of("/x", "", deep)


# --- learning --------------------------------------------------------------------------------------

def test_kinds_are_inferred_from_the_values_seen(profile):
    kinds = {key: field.kind for key, field in profile.endpoints[f"POST {LOGIN}"].fields.items()}
    assert kinds == {"json:email": "email", "json:password": "secret"}
    assert profile.endpoints[f"GET {SEARCH}"].fields["query:q"].kind == "prose"
    assert profile.endpoints["GET /rest/products/{n}/reviews"].fields["path:3"].kind == "number"
    assert profile.endpoints["POST /api/Feedbacks"].fields["json:rating"].kind == "number"
    assert profile.endpoints["GET /api/Products"].fields["query:sort"].kind == "prose"  # sixty requests: too few for an enum


def test_pages_with_no_fields_are_not_profiled(profile):
    assert not any(name.endswith(" /") for name in profile.endpoints)


def test_a_field_seen_too_few_times_is_not_profiled():
    rows = [Observed("GET", SEARCH, "q=apple")] * (MIN_SAMPLES - 1)
    assert Profile.learn(rows).endpoints == {}
    assert Profile.learn(rows, min_samples=2).endpoints != {}


def test_a_small_set_of_short_values_becomes_an_enum_only_with_enough_evidence():
    many = [Observed("GET", "/api/Products", f"sort={v}") for v in ("price", "name", "rating") * 40]
    field = Profile.learn(many).endpoints["GET /api/Products"].fields["query:sort"]
    assert field.kind == "enum" and field.values == ["name", "price", "rating"]
    assert "price" in json.dumps(Profile.learn(many).to_dict())  # the one thing a profile keeps verbatim: a small, public choice list
    few = Profile.learn(many[:60]).endpoints["GET /api/Products"].fields["query:sort"]
    assert few.kind != "enum"  # sixty requests are not enough to call it a fixed choice


def test_a_free_text_field_is_never_an_enum_however_few_words_it_has_seen():
    rows = [Observed("GET", SEARCH, f"q={w}") for w in ("apple", "pear", "plum") * 80]
    assert Profile.learn(rows).endpoints[f"GET {SEARCH}"].fields["query:q"].kind == "prose"


@pytest.mark.parametrize("name", ["password", "passwordRepeat", "securityAnswer", "current", "new", "repeat", "apiKey", "token"])
def test_secret_looking_fields_are_secrets_and_never_enums(name):
    field = infer(name, ["a", "b", "c"] * 30)
    assert field.kind == "secret" and field.values is None


def test_an_author_is_a_name_not_a_secret():
    assert infer("author", [f"person{i}@example.com" for i in range(20)]).kind == "email"
    assert infer("author", ["Ann", "Bob", "Cy Young"] * 5).kind == "prose"


def test_the_profile_never_stores_what_users_typed(profile, tmp_path):
    path = tmp_path / "profile.json"
    profile.save(path)
    stored = path.read_text()
    for private in ("user7@example.com", "S3cret-", "gift card", "kids' mix", "banana smoothie"):
        assert private not in stored


# --- checking --------------------------------------------------------------------------------------

def test_requests_shaped_like_the_traffic_are_normal_shaped(profile):
    for method, path, query, body in (
        ("GET", SEARCH, "q=mango%20smoothie", ""),
        ("GET", SEARCH, "q=Tom%20%26%20Jerry%21", ""),
        ("GET", SEARCH, "q=%24" + "19.99", ""),  # a price
        ("POST", LOGIN, "", json.dumps({"email": "o'brien@example.org", "password": "p@ss\"word'1\\<>{}"})),
        ("GET", "/rest/products/12/reviews", "", ""),
    ):
        assert profile.check(method, path, query, body).normal_shaped, (path, query, body)


@pytest.mark.parametrize("query,why", [
    ("q=%7B%7Bname%7D%7D", "unusual-character"),
    ("q=a%3Cb", "unusual-character"),
    ("q=x%3Dy", "unusual-character"),
    ("q=%24%28id%29", "unusual-character"),
    ("q=%2541", "decodes-again"),
    ("q=a%26amp%3Bb", "decodes-again"),
    ("q=a%2F%2A%2A%2Fb", "comment-marker"),
    ("q=line%0Abreak", "line-break"),
    ("q=" + "a" * 2000, "too-long"),
    ("q=ok&extra=1", "unknown-field"),
])
def test_things_that_do_not_look_like_normal_text_are_reported(profile, query, why):
    result = profile.check("GET", SEARCH, query)
    assert result.known and not result.normal_shaped and any(why in d for d in result.deviations), result


def test_a_secret_field_may_hold_anything_a_password_can_but_not_a_novel(profile):
    ok = profile.check("POST", LOGIN, "", json.dumps({"email": "a@b.example", "password": "<script>'--"}))
    assert ok.normal_shaped  # an opaque secret: its text is not judged as prose
    bad = profile.check("POST", LOGIN, "", json.dumps({"email": "admin'--", "password": "x"}))
    assert not bad.normal_shaped and any("not-an-email" in d for d in bad.deviations)
    assert not profile.check("POST", LOGIN, "", json.dumps({"email": "a@b.example", "password": "x" * 5000})).normal_shaped


def test_a_number_field_takes_numbers_only(profile):
    assert not profile.check("GET", "/rest/products/12/reviews", "", "").deviations
    assert profile.check("POST", "/api/Feedbacks", "", json.dumps({"comment": "ok", "rating": "5 OR 1=1"})).deviations
    assert profile.check("POST", "/api/Feedbacks", "", json.dumps({"comment": "ok", "rating": 5})).normal_shaped


def test_unknown_endpoints_and_fields_are_never_normal_shaped(profile):
    assert profile.check("GET", "/admin/export") == Check(False, ("unknown-endpoint",))
    assert profile.check("DELETE", SEARCH, "q=x") == Check(False, ("unknown-endpoint",))
    assert not profile.check("GET", SEARCH, "q=x&debug=1").normal_shaped
    assert profile.check("GET", SEARCH, "&".join(f"p{i}=1" for i in range(500))) == Check(False, ("too-complex",))


def test_a_long_review_is_not_penalised_for_being_long(profile):
    assert profile.check("POST", "/api/Feedbacks", "", json.dumps({"comment": "great " * 40, "rating": 5})).normal_shaped


# --- storage ---------------------------------------------------------------------------------------

def test_a_profile_survives_saving_and_loading(profile, tmp_path):
    path = tmp_path / "models" / "profile.json"
    profile.save(path)
    assert not list(path.parent.glob("*.partial"))  # written whole, then renamed
    again = Profile.load(path)
    assert again.to_dict() == profile.to_dict()
    assert again.check("GET", SEARCH, "q=mango").normal_shaped


def test_a_profile_with_the_wrong_version_or_a_made_up_kind_is_refused(profile):
    data = profile.to_dict()
    with pytest.raises(ValueError):
        Profile.from_dict({**data, "version": 99})
    data["endpoints"][f"GET {SEARCH}"]["fields"]["query:q"]["kind"] = "nonsense"
    with pytest.raises(ValueError):
        Profile.from_dict(data)


def test_journeys_are_read_from_json_lines(tmp_path):
    path = tmp_path / "j.jsonl"
    path.write_text(json.dumps({"method": "GET", "path": "/a", "query": "x=1", "body": ""}) + "\n\n"
                    + json.dumps({"method": "POST", "path": "/b"}) + "\n")
    assert list(load_journeys(path)) == [Observed("GET", "/a", "x=1", ""), Observed("POST", "/b", "", "")]
