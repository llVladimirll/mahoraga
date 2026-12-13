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
