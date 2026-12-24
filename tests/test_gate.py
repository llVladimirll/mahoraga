"""Tests for the Gate: forwarding, header handling, errors, logging."""

import json
import logging
from dataclasses import replace

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from gate.access_log import LOGGER_NAME
from gate.config import Settings
from gate.main import create_app

SETTINGS = Settings(
    upstream_url="http://upstream.test",
    upstream_timeout=5,
    log_level="INFO",
    log_file=None,
    model_dir="/nonexistent",
)


@pytest.fixture(autouse=True)
def _sqlite_tmp(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "tests.test_gate.SETTINGS", replace(SETTINGS, sqlite_path=str(tmp_path / "t.db"))
    )


def make_client(handler, settings=None) -> TestClient:
    app = create_app(
        settings or SETTINGS,
        transport=httpx.MockTransport(handler),
        redis=FakeAsyncRedis(),
    )
    return TestClient(app)


def test_get_is_forwarded_with_query_and_status():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(201, text="hello", headers={"x-app": "1"})

    with make_client(handler) as client:
        response = client.get("/search?q=cats&page=2")

    assert seen["url"] == "http://upstream.test/search?q=cats&page=2"
    assert response.status_code == 201
    assert response.text == "hello"
    assert response.headers["x-app"] == "1"


def test_post_body_is_forwarded():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["body"] = request.content
        return httpx.Response(200)

    with make_client(handler) as client:
        client.post("/login", content=b'{"a": 1}')

    assert seen == {"method": "POST", "body": b'{"a": 1}'}


def test_hop_by_hop_stripped_and_forwarding_headers_added():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["headers"] = request.headers
        return httpx.Response(200, headers={"keep-alive": "timeout=5", "x-ok": "y"})

    with make_client(handler) as client:
        response = client.get("/", headers={"Keep-Alive": "300", "X-Custom": "z"})

    headers = seen["headers"]
    assert "keep-alive" not in headers
    assert headers["x-custom"] == "z"
    assert headers["x-forwarded-for"] == "testclient"
    assert headers["x-forwarded-proto"] == "http"
    assert "keep-alive" not in response.headers
    assert response.headers["x-ok"] == "y"


def test_existing_forwarded_for_is_extended():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["xff"] = request.headers["x-forwarded-for"]
        return httpx.Response(200)

    with make_client(handler) as client:
        client.get("/", headers={"X-Forwarded-For": "1.2.3.4"})

    assert seen["xff"] == "1.2.3.4, testclient"


def test_upstream_unreachable_returns_502():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    with make_client(handler) as client:
        assert client.get("/").status_code == 502


def test_upstream_timeout_returns_504():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    with make_client(handler) as client:
        assert client.get("/").status_code == 504


def test_health_is_not_proxied():
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail("health must not reach upstream")

    with make_client(handler) as client:
        response = client.get("/_gate/health")

    assert response.json() == {"status": "ok"}


def test_access_log_has_fields_and_no_secrets(caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="abc")

    with make_client(handler) as client:
        # Attach after startup: the lifespan resets logger handlers.
        logging.getLogger(LOGGER_NAME).addHandler(caplog.handler)
        with caplog.at_level(logging.INFO, logger=LOGGER_NAME):
            client.post(
                "/rest/user/login?x=1",
                content=b"password=hunter2",
                headers={"Authorization": "Bearer secret-token", "Cookie": "sid=abc"},
            )

    record = json.loads(caplog.records[-1].getMessage())
    assert record["method"] == "POST"
    assert record["path"] == "/rest/user/login"
    assert record["query"] == "x=1"
    assert record["status"] == 200
    assert record["request_bytes"] == len(b"password=hunter2")
    assert record["response_bytes"] == 3
    assert {"ts", "client_ip", "latency_ms"} <= record.keys()
    raw = json.dumps(record)
    assert "hunter2" not in raw and "secret-token" not in raw and "sid=abc" not in raw


def test_query_and_path_are_forwarded_byte_for_byte():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["target"] = request.url.raw_path
        return httpx.Response(200)

    with make_client(handler) as client:
        client.get("/a%2Fb/c?q=apple%20pie&e=%27hi%27+there&x=a%2Bb")

    assert seen["target"] == b"/a%2Fb/c?q=apple%20pie&e=%27hi%27+there&x=a%2Bb"


def test_upstream_is_asked_for_uncompressed_content():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["ae"] = request.headers["accept-encoding"]
        return httpx.Response(200)

    with make_client(handler) as client:
        client.get("/", headers={"Accept-Encoding": "gzip, deflate, br, zstd"})

    assert seen["ae"] == "identity"


def test_repeated_response_headers_are_not_merged():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers=[
                ("set-cookie", "a=1; Path=/; HttpOnly"),
                ("set-cookie", "b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/"),
                ("location", "/next"),
            ],
        )

    with make_client(handler) as client:
        response = client.get("/", follow_redirects=False)

    assert response.headers.get_list("set-cookie") == [
        "a=1; Path=/; HttpOnly",
        "b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/",
    ]
    assert response.headers["location"] == "/next"
