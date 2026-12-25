"""Tests for the request pipeline through the Gate: rules, rate limit, bans, memory."""

import sqlite3
from dataclasses import replace

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from gate.config import Settings
from gate.main import create_app


# Fake 32-hex "password hash" used as leaked data in Exit Guard tests.
FAKE_HASH = "0123456789abcdef" * 2


def ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="app")


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        upstream_url="http://upstream.test",
        upstream_timeout=5,
        log_level="INFO",
        log_file=None,
        sqlite_path=str(tmp_path / "attacks.db"),
        model_dir=str(tmp_path / "no-models"),
        rate_limit_requests=5,
        rate_limit_window=60,
        ban_after_blocks=3,
        ban_seconds=60,
    )


def make_client(settings: Settings, redis=None) -> TestClient:
    app = create_app(settings, transport=httpx.MockTransport(ok), redis=redis or FakeAsyncRedis())
    return TestClient(app)


def logged_attacks(settings: Settings) -> list[tuple]:
    with sqlite3.connect(settings.sqlite_path) as conn:
        return conn.execute("SELECT client_ip, rule, action FROM attacks ORDER BY id").fetchall()


def test_normal_request_passes(settings):
    with make_client(settings) as client:
        assert client.get("/rest/products/search?q=apple").text == "app"
    assert logged_attacks(settings) == []


def test_attack_is_blocked_and_logged(settings):
    with make_client(settings) as client:
        response = client.get("/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--")
    assert response.status_code == 403
    assert "union" not in response.text.lower()  # never reveal the matched rule
    assert logged_attacks(settings) == [("testclient", "sqli-union-select", "blocked")]


def test_attack_in_body_is_blocked(settings):
    with make_client(settings) as client:
        response = client.post("/comment", content=b"<script>alert(1)</script>")
    assert response.status_code == 403


def test_rate_limit_returns_429_with_retry_after(settings):
    with make_client(settings) as client:
        codes = [client.get("/").status_code for _ in range(7)]
        last = client.get("/")
    assert codes[:5] == [200] * 5
    assert codes[5] == 429
    assert last.headers["retry-after"] == "60"
    assert ("testclient", "rate-limit", "throttled") in logged_attacks(settings)


def test_repeat_offender_is_banned_even_for_clean_requests(settings):
    with make_client(settings) as client:
        for _ in range(3):
            assert client.get("/?q=<script>").status_code == 403
        clean = client.get("/")
    assert clean.status_code == 403
    assert len(logged_attacks(settings)) == 3  # banned hits don't flood the log


def test_fails_open_when_redis_is_down(settings):
    class BrokenRedis(FakeAsyncRedis):
        async def exists(self, *args, **kwargs):
            raise RedisConnectionError("down")

    with make_client(settings, redis=BrokenRedis()) as client:
        assert client.get("/").status_code == 200


def make_leaky_client(settings: Settings, body: bytes, content_type="application/json"):
    def leaky(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-type": content_type})

    app = create_app(settings, transport=httpx.MockTransport(leaky), redis=FakeAsyncRedis())
    return TestClient(app)


def test_leaking_response_is_blocked_and_logged(settings):
    import json

    leak = json.dumps({"password": FAKE_HASH}).encode()
    with make_leaky_client(settings, leak) as client:
        response = client.get("/api/Users")
    assert response.status_code == 502
    assert FAKE_HASH[:8] not in response.text
    assert logged_attacks(settings) == [("testclient", "exit-guard:password-hash", "response-blocked")]


def test_response_leak_does_not_count_as_a_strike(settings):
    import json

    leak = json.dumps({"password": FAKE_HASH}).encode()
    with make_leaky_client(settings, leak) as client:
        for _ in range(5):  # ban threshold is 3 in these settings
            assert client.get("/api/Users").status_code == 502
    with make_leaky_client(settings, b"fine", "text/plain") as client:
        assert client.get("/").status_code == 200  # not banned


def test_exit_guard_can_be_disabled(settings):
    import json

    leak = json.dumps({"password": FAKE_HASH}).encode()
    with make_leaky_client(replace(settings, exit_guard_enabled=False), leak) as client:
        assert client.get("/api/Users").status_code == 200


# --- request size limit and hostile bodies -----------------------------------------------------------


def test_deeply_nested_json_body_does_not_crash_the_gate(settings):
    with make_client(settings) as client:
        reply = client.post("/login", content="[" * 5000 + "]" * 5000, headers={"Content-Type": "application/json"})
    assert reply.status_code == 200 and reply.text == "app"


def test_body_over_the_limit_is_refused_with_413_and_logged(settings):
    small = replace(settings, max_body_bytes=100)
    with make_client(small) as client:
        reply = client.post("/upload", content=b"x" * 101)
        assert reply.status_code == 413 and reply.text == "Request body too large"
        assert client.post("/upload", content=b"x" * 100).status_code == 200  # exactly at the limit is fine
    assert ("body-too-large", "blocked") in [(row[1], row[2]) for row in logged_attacks(small)]


def test_chunked_body_over_the_limit_is_cut_off_without_a_content_length(settings):
    small = replace(settings, max_body_bytes=100)

    def chunks():
        for _ in range(10):
            yield b"x" * 50

    with make_client(small) as client:
        assert client.post("/upload", content=chunks()).status_code == 413


def test_oversize_requests_still_count_toward_the_rate_limit_but_are_not_strikes(settings):
    small = replace(settings, max_body_bytes=10, rate_limit_requests=3, ban_after_blocks=1)
    with make_client(small) as client:
        codes = [client.post("/upload", content=b"x" * 50).status_code for _ in range(5)]
        assert codes[:3] == [413, 413, 413] and codes[3:] == [429, 429]  # limited, and never banned (403)


def test_a_banned_client_is_refused_before_its_oversize_body_matters(settings):
    small = replace(settings, max_body_bytes=10, ban_after_blocks=1)
    with make_client(small) as client:
        assert client.get("/?q=%27+OR+1%3D1--").status_code == 403
        assert client.post("/upload", content=b"x" * 50).status_code == 403  # the ban, not the size, answers
