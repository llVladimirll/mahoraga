"""Tests for the decoy: profile validation, rendering, safety and the shipped Juice Shop profile."""

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from decoy.engine import Engine
from decoy.main import create_app
from decoy.profile import ProfileError, load_profile, parse_profile
from exit_guard.guard import ExitGuard, GuardLimits

SHIPPED = Path(__file__).parent.parent / "decoy" / "profiles" / "juice-shop.yml"
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")


def minimal(**overrides) -> dict:
    document = {
        "collections": {"items": {"count": 3, "fields": {"id": "sequence", "email": "email"}}},
        "routes": [{"path": "/items/{id}", "json": {"item": {"$row": "items"}}}],
        "fallback": {"status": 404, "text": "no"},
    }
    document.update(overrides)
    return document


@pytest.fixture(scope="module")
def shipped_engine() -> Engine:
    return Engine(load_profile(SHIPPED), seed=7)


def body_of(engine: Engine, method: str, path: str):
    answer = engine.answer(method, path)
    return answer.status, json.loads(answer.body) if answer.body.startswith((b"{", b"[")) else answer.body


# --- the shipped Juice Shop profile -------------------------------------------------------

def test_shipped_profile_loads():
    profile = load_profile(SHIPPED)
    assert profile.name == "juice-shop" and profile.routes and profile.collections


@pytest.mark.parametrize("method,path", [
    ("GET", "/"), ("GET", "/rest/products/search"), ("GET", "/api/Products"), ("GET", "/api/Products/2"),
    ("GET", "/api/Users"), ("GET", "/api/Feedbacks"), ("POST", "/rest/user/login"),
    ("GET", "/rest/user/whoami"), ("GET", "/rest/basket/4"),
])
def test_shipped_routes_answer_with_200(shipped_engine, method, path):
    assert shipped_engine.answer(method, path).status == 200


@pytest.mark.parametrize("path", ["/", "/rest/products/search", "/api/Users", "/api/Feedbacks", "/rest/basket/4"])
def test_shipped_responses_never_trip_exit_guard(shipped_engine, path):
    """Decoy answers still leave through Exit Guard, so they must not look like a leak."""
    answer = shipped_engine.answer("GET", path)
    assert ExitGuard(GuardLimits()).inspect(answer.media_type, answer.body) is None


def test_all_fake_emails_use_reserved_example_domains(shipped_engine):
    text = " ".join(shipped_engine.answer("GET", p).body.decode()
                    for p in ("/api/Users", "/rest/user/whoami", "/rest/user/login"))
    emails = re.findall(r"[\w.+-]+@[\w.-]+", text)
    assert emails and all(email.endswith(EXAMPLE_DOMAINS) for email in emails)


def test_login_accepts_anything_and_returns_a_token(shipped_engine):
    status, body = body_of(shipped_engine, "POST", "/rest/user/login")
    assert status == 200 and body["authentication"]["token"].count(".") == 2


# --- determinism and data ----------------------------------------------------------------

def test_same_seed_same_data_different_seed_different_data():
    profile = load_profile(SHIPPED)
    first, again, other = (Engine(profile, seed) for seed in (1, 1, 2))
    assert first.answer("GET", "/api/Users").body == again.answer("GET", "/api/Users").body
    assert first.answer("GET", "/api/Users").body != other.answer("GET", "/api/Users").body


def test_default_seed_is_random_per_start():
    profile = load_profile(SHIPPED)
    assert Engine(profile).seed != Engine(profile).seed


def test_repeated_requests_agree(shipped_engine):
    assert shipped_engine.answer("GET", "/api/Users").body == shipped_engine.answer("GET", "/api/Users").body


# --- routing -----------------------------------------------------------------------------

def test_row_lookup_and_missing_row_falls_back():
    engine = Engine(parse_profile(minimal()), seed=1)
    assert body_of(engine, "GET", "/items/2")[1]["item"]["id"] == 2
    assert engine.answer("GET", "/items/99").status == 404
    assert engine.answer("GET", "/items/1/extra").status == 404  # {id} is one path segment


def test_unknown_path_and_wrong_method_use_the_fallback():
    engine = Engine(parse_profile(minimal()), seed=1)
    assert engine.answer("GET", "/nope").status == 404
    assert engine.answer("DELETE", "/items/1").status == 404


def test_paths_match_case_insensitively_like_express():
    assert Engine(parse_profile(minimal()), seed=1).answer("GET", "/ITEMS/1").status == 200


def test_head_answers_without_a_body():
    answer = Engine(parse_profile(minimal()), seed=1).answer("HEAD", "/items/1")
    assert answer.status == 200 and answer.body == b""


# --- safety ------------------------------------------------------------------------------

def test_nothing_the_client_sends_is_echoed_back():
    client = TestClient(create_app(load_profile(SHIPPED), seed=3))
    marker = "ZZ-ATTACKER-MARKER-ZZ"
    responses = [
        client.get("/rest/products/search", params={"q": f"<script>{marker}</script>"}),
        client.post("/rest/user/login", json={"email": marker, "password": marker}),
        client.get(f"/{marker}"),
        client.get("/api/Products/1", headers={"X-Test": marker}),
    ]
    assert all(marker not in response.text for response in responses)


def test_app_serves_profile_headers_and_content_types():
    client = TestClient(create_app(load_profile(SHIPPED), seed=3))
    response = client.get("/api/Products")
    assert response.headers["x-powered-by"] == "Express"
    assert response.headers["content-type"].startswith("application/json")
    assert client.get("/").headers["content-type"].startswith("text/html")


def test_yaml_with_code_execution_tags_is_refused(tmp_path):
    evil = tmp_path / "evil.yml"
    evil.write_text("name: !!python/object/apply:os.system ['id']\nfallback: {status: 404}\n")
    with pytest.raises(ProfileError):
        load_profile(evil)


def test_oversized_or_missing_profile_is_refused(tmp_path):
    big = tmp_path / "big.yml"
    big.write_text("a: " + "x" * 300_000)
    with pytest.raises(ProfileError):
        load_profile(big)
    with pytest.raises(ProfileError):
        load_profile(tmp_path / "missing.yml")


# --- profile validation ------------------------------------------------------------------

@pytest.mark.parametrize("change,message", [
    ({"fallback": None}, "fallback"),
    ({"routes": [{"path": "no-slash", "json": {}}]}, "start with"),
    ({"routes": [{"path": "/x", "method": "STEAL", "json": {}}]}, "method"),
    ({"routes": [{"path": "/x", "status": 99, "json": {}}]}, "status"),
    ({"routes": [{"path": "/x", "json": {}, "html": "<p>"}]}, "only one"),
    ({"routes": [{"path": "/x", "json": {"$nope": 1}}]}, "directive"),
    ({"routes": [{"path": "/x", "json": {"$fake": "ssn"}}]}, "unknown fake kind"),
    ({"routes": [{"path": "/x", "json": {"$fake": "sequence"}}]}, "collection"),
    ({"routes": [{"path": "/x", "json": {"$collection": "ghosts"}}]}, "unknown collection"),
    ({"routes": [{"path": "/x", "json": {"$row": "items"}}]}, "needs a"),
    ({"routes": [{"path": "/x", "json": {"$param": "id"}}]}, "not in the route path"),
    ({"collections": {"items": {"count": 0, "fields": {"id": "sequence"}}}}, "count"),
    ({"collections": {"items": {"count": 5, "fields": {}}}}, "fields"),
    ({"collections": {"items": {"count": 5, "fields": {"c": "card_number"}}}}, "unknown fake kind"),
    ({"collections": {"items": {"count": 5, "fields": {"c": {"kind": "choice"}}}}}, "values"),
])
def test_invalid_profiles_are_rejected_with_a_clear_message(change, message):
    document = minimal()
    document.update(change)
    if document["fallback"] is None:
        del document["fallback"]
    with pytest.raises(ProfileError, match=message):
        parse_profile(document)


def test_a_profile_must_be_a_mapping():
    with pytest.raises(ProfileError):
        parse_profile(["not", "a", "mapping"])
