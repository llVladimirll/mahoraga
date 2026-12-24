"""The Brain inside the Gate: shadow vs enforce, logging, and failing safe."""

import sqlite3
from dataclasses import replace

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from brain.brain import Brain
from gate.config import Settings
from gate.main import create_app

ATTACK_URL = "/rest/products/search?q=1%20OR%201%3D1"  # fixed rules miss this; the model flags it
UNUSUAL_URL = "/x?q=" + "%2525" * 40 + "AAAA" * 30


def ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="app")


@pytest.fixture
def settings(tmp_path, trained) -> Settings:
    return Settings(
        upstream_url="http://upstream.test", upstream_timeout=5, log_level="WARNING", log_file=None,
        sqlite_path=str(tmp_path / "attacks.db"), model_dir=str(trained[0]),
        ban_after_blocks=3, rate_limit_requests=1000,
    )


def client_for(settings, redis=None, brain=None) -> TestClient:
    return TestClient(create_app(settings, transport=httpx.MockTransport(ok),
                                 redis=redis or FakeAsyncRedis(), brain=brain))


def log_rows(settings):
    with sqlite3.connect(settings.sqlite_path) as conn:
        return conn.execute("SELECT rule, action, verdict, score IS NOT NULL FROM attacks ORDER BY id").fetchall()


def test_shadow_mode_scores_and_logs_but_never_blocks(settings):
    with client_for(replace(settings, brain_mode="shadow")) as client:
        assert client.get(ATTACK_URL).status_code == 200
    assert log_rows(settings) == [("brain:pattern", "shadow-block", "attack", 1)]


def test_enforce_mode_blocks_and_counts_a_strike(settings):
    redis = FakeAsyncRedis()
    with client_for(replace(settings, brain_mode="enforce"), redis=redis) as client:
        assert client.get(ATTACK_URL).status_code == 403
        assert client.get("/rest/products/search?q=apple").status_code == 200
        for _ in range(2):
            client.get(ATTACK_URL)
        assert client.get("/").status_code == 403  # three strikes: banned
    assert log_rows(settings)[0] == ("brain:pattern", "blocked", "attack", 1)


def test_normal_traffic_leaves_no_log_entry(settings):
    with client_for(settings) as client:
        assert client.get("/rest/products/search?q=apple%20juice").status_code == 200
    assert log_rows(settings) == []


def test_unusual_requests_are_logged_and_forwarded_even_in_enforce_mode(settings):
    brain = Brain.load(settings.model_dir, block_threshold=1.1)
    with client_for(replace(settings, brain_mode="enforce"), brain=brain) as client:
        assert client.get(UNUSUAL_URL).status_code == 200
    assert log_rows(settings) == [("brain:anomaly", "unusual", "unusual", 1)]
    with sqlite3.connect(settings.sqlite_path) as conn:
        assert conn.execute("SELECT anomaly FROM attacks").fetchone()[0] > 0


def test_fixed_rules_still_win_and_are_logged_as_before(settings):
    with client_for(settings) as client:
        assert client.get("/?q=<script>alert(1)</script>").status_code == 403
    assert log_rows(settings)[0][:2] == ("xss-script-tag", "blocked")


def test_a_failing_model_never_stops_traffic(settings):
    class Broken(Brain):
        loaded = True

        def assess(self, *args):
            raise RuntimeError("model exploded")

    with client_for(settings, brain=Broken()) as client:
        assert client.get(ATTACK_URL).status_code == 200


def test_rules_and_brain_keep_working_when_redis_is_down(settings):
    class BrokenRedis(FakeAsyncRedis):
        async def exists(self, *args, **kwargs):
            raise RedisConnectionError("down")

        async def incr(self, *args, **kwargs):
            raise RedisConnectionError("down")

    with client_for(replace(settings, brain_mode="enforce"), redis=BrokenRedis()) as client:
        assert client.get("/").status_code == 200  # fails open
        assert client.get("/?q=<script>alert(1)</script>").status_code == 403  # rules still run
        assert client.get(ATTACK_URL).status_code == 403  # so does the Brain


def test_old_database_is_upgraded_in_place(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, "
                     "client_ip TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, "
                     "query TEXT NOT NULL, rule TEXT NOT NULL, action TEXT NOT NULL)")
        conn.execute("INSERT INTO attacks VALUES (1,'t','ip','GET','/','','r','blocked')")
    from memory.attack_log import AttackLog

    log = AttackLog(str(path))
    log.record(client_ip="ip", method="GET", path="/", query="", rule="brain:pattern",
               action="shadow-block", score=0.9, verdict="attack")
    rows = log.recent()
    assert [r["score"] for r in rows] == [0.9, None]  # new row kept its score; old row survived


def test_json_text_starting_with_a_hash_is_not_blocked_but_injection_still_is(settings):
    with client_for(settings) as client:
        harmless = client.post("/api/Feedbacks", json={"comment": "#1 best juice", "rating": 5})
        attack = client.post("/rest/user/login", json={"email": "' OR 1=1--", "password": "x"})
    assert harmless.status_code == 200
    assert attack.status_code == 403
