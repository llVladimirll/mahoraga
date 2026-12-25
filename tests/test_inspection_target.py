"""The Gate must inspect the whole request target, including what follows an encoded '#' or '?'.

Starlette rebuilds ``request.url`` from the already-decoded path, so an encoded ``#`` made
everything after it look like a URL fragment and vanish, while the full raw path was still
forwarded to the app. Rules, models and trap checks all read the path; none of them saw it.
"""

import sqlite3

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from gate.config import Settings
from gate.main import create_app


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        upstream_url="http://upstream.test", upstream_timeout=5, log_level="WARNING", log_file=None,
        sqlite_path=str(tmp_path / "attacks.db"), model_dir=str(tmp_path / "no-models"), rate_limit_requests=10**6,
    )


class Upstream:
    def __init__(self) -> None:
        self.targets: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.targets.append(request.url.raw_path.decode())
        return httpx.Response(200, text="app")


@pytest.mark.parametrize("path", [
    "/x%23%3Cscript%3Ealert(1)%3C/script%3E",
    "/api/Products/1%23%27%20UNION%20SELECT%20NULL--",
    "/api/Products/1%3F%27%20UNION%20SELECT%20NULL--",
    "/a%23/b/..%2f..%2fetc/passwd",
    "/ok%23%23%23%3Cimg%20onerror%3Dalert(1)%20src%3Dx%3E",
])
def test_an_attack_hidden_behind_an_encoded_hash_or_question_mark_is_blocked(settings, path):
    upstream = Upstream()
    with TestClient(create_app(settings, transport=httpx.MockTransport(upstream), redis=FakeAsyncRedis())) as client:
        assert client.get(path).status_code == 403
    assert upstream.targets == []  # and it never reaches the app


def test_the_attack_log_records_the_whole_path(settings):
    with TestClient(create_app(settings, transport=httpx.MockTransport(Upstream()), redis=FakeAsyncRedis())) as client:
        client.get("/x%23%3Cscript%3Ealert(1)%3C/script%3E")
    with sqlite3.connect(settings.sqlite_path) as conn:
        assert conn.execute("SELECT path FROM attacks").fetchone()[0] == "/x#<script>alert(1)</script>"


def test_innocent_requests_with_encoded_symbols_still_pass_and_are_forwarded_unchanged(settings):
    upstream = Upstream()
    with TestClient(create_app(settings, transport=httpx.MockTransport(upstream), redis=FakeAsyncRedis())) as client:
        assert client.get("/rest/products/search?q=C%23%20and%20F%23").status_code == 200
        assert client.get("/files/report%231%20final.pdf").status_code == 200
    assert upstream.targets == ["/rest/products/search?q=C%23%20and%20F%23", "/files/report%231%20final.pdf"]
