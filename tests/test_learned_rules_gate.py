"""The Gate applying rules the Wheel learned: loading, validation, refresh, outages and precedence."""

import json
import sqlite3
import time
from dataclasses import replace

import httpx
import pytest
from fakeredis import FakeAsyncRedis, FakeRedis, FakeServer
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisDown

from brain.learned import compile_learned
from gate.config import Settings
from gate.learned_rules import MAX_RULES, LearnedRules
from gate.main import create_app
from tests.test_decoy_routing import Rig, settings  # noqa: F401  (fixture, used by the end-to-end test)
from tests.test_wheel import wheel_settings
from tests.test_wheel_rules import confirmed_attacker, xpath_family
from wheel.config import WheelSettings
from wheel.run import run_turn
from wheel.rulestore import RuleStore

ATTACK = "/rest/products/search?q=zzqx%20frobnicate%20quux%20payload"  # nothing fixed matches this
PATTERN = r"frobnicate\s*quux"


@pytest.fixture
def bare(tmp_path) -> Settings:
    """No models and no decoy: only fixed rules, learned rules and the log."""
    return Settings(
        upstream_url="http://upstream.test", upstream_timeout=5, log_level="WARNING", log_file=None,
        sqlite_path=str(tmp_path / "attacks.db"), model_dir=str(tmp_path / "no-models"), rate_limit_requests=10**6,
        learned_rules_refresh_seconds=0.02,
    )


class Upstream:
    def __init__(self) -> None:
        self.paths: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        return httpx.Response(200, text="app")


class Gate:
    def __init__(self, settings: Settings, redis: FakeAsyncRedis | None = None) -> None:
        self.settings, self.upstream = settings, Upstream()
        self.redis = redis or FakeAsyncRedis()
        self.client = TestClient(create_app(settings, transport=httpx.MockTransport(self.upstream), redis=self.redis))

    def __enter__(self) -> "Gate":
        self.client.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self.client.__exit__(*exc)

    def set_rule(self, family: str, value: object) -> None:
        raw = value if isinstance(value, (str, bytes)) else json.dumps(value)
        self.client.portal.call(self.redis.set, f"wheel:rule:{family}", raw)

    def delete_rule(self, family: str) -> None:
        self.client.portal.call(self.redis.delete, f"wheel:rule:{family}")

    def get(self, path: str) -> httpx.Response:
        return self.client.get(path)

    def attack_rows(self) -> list[tuple]:
        with sqlite3.connect(self.settings.sqlite_path) as conn:
            return conn.execute("SELECT rule, action FROM attacks ORDER BY id").fetchall()


def wait_for_refresh() -> None:
    time.sleep(0.05)


# --- applying rules ----------------------------------------------------------------------

def test_a_learned_rule_blocks_what_it_matches_and_is_logged_as_a_wheel_rule(bare):
    with Gate(bare) as gate:
        assert gate.get(ATTACK).status_code == 200  # nothing knows this attack yet
        gate.set_rule("f-1", {"pattern": PATTERN, "turn": 1})
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 403
        assert gate.get("/rest/products/search?q=apple").text == "app"
    assert gate.attack_rows() == [("wheel:f-1", "blocked")]
    assert gate.upstream.paths.count("/rest/products/search") == 2  # the blocked one never reached the app


def test_a_learned_rule_hit_counts_as_a_strike(bare):
    with Gate(bare) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        wait_for_refresh()
        gate.get(ATTACK)
        assert gate.client.portal.call(gate.redis.get, "strikes:testclient") == b"1"


def test_repeated_learned_rule_hits_lead_to_a_ban_like_any_rule(bare):
    with Gate(replace(bare, ban_after_blocks=3)) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        wait_for_refresh()
        for _ in range(3):
            gate.get(ATTACK)
        assert gate.client.portal.call(gate.redis.exists, "ban:testclient") == 1
        assert gate.get("/").status_code == 403


def test_a_fixed_rule_wins_over_a_learned_one(bare):
    with Gate(bare) as gate:
        gate.set_rule("f-1", {"pattern": r"union\s*select\s*null"})
        wait_for_refresh()
        gate.get("/rest/products/search?q=%27%20UNION%20SELECT%20NULL--")
    assert gate.attack_rows() == [("sqli-union-select", "blocked")]


def test_a_learned_rule_sees_through_the_same_encodings_as_fixed_rules(bare):
    with Gate(bare) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        wait_for_refresh()
        for variant in ("FROBNICATE%20%20QUUX", "frobnicate%2509quux", "%66robnicate/**/quux", "frobnicate%0aquux"):
            assert gate.get(f"/x?q={variant}").status_code == 403, variant


def test_a_learned_rule_also_inspects_the_body(bare):
    with Gate(bare) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        wait_for_refresh()
        assert gate.client.post("/api/Feedbacks", json={"comment": "a frobnicate  quux b"}).status_code == 403


# --- keeping rules fresh -----------------------------------------------------------------

def test_new_rules_apply_without_a_restart_and_removed_rules_stop_applying(bare):
    with Gate(bare) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 403
        gate.delete_rule("f-1")  # what expiry or `wheel.manage remove` does
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 200


def test_rules_are_cached_between_refreshes(bare):
    with Gate(replace(bare, learned_rules_refresh_seconds=60)) as gate:
        assert gate.get(ATTACK).status_code == 200  # loads (and caches) the empty rule set
        gate.set_rule("f-1", {"pattern": PATTERN})
        assert gate.get(ATTACK).status_code == 200  # still the cached view: a deliberate trade for speed


def test_turning_the_feature_off_ignores_stored_rules(bare):
    with Gate(replace(bare, learned_rules_refresh_seconds=0)) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        assert gate.get(ATTACK).status_code == 200


def test_the_last_known_rules_keep_applying_if_redis_goes_down(bare):
    class Flaky(FakeAsyncRedis):
        down = False

        def scan_iter(self, *args, **kwargs):
            if self.down:
                raise RedisDown("down")
            return super().scan_iter(*args, **kwargs)

    redis = Flaky()
    with Gate(bare, redis) as gate:
        gate.set_rule("f-1", {"pattern": PATTERN})
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 403
        redis.down = True
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 403  # a Redis outage must not switch the learned rules off


# --- never trusting what is in Redis -----------------------------------------------------

@pytest.mark.parametrize("value", [
    "not json", "[]", '"text"', "null", {"pattern": 5}, {"pattern": None}, {}, {"pattern": ""},
    {"pattern": "(a+)+$"}, {"pattern": ".*"}, {"pattern": "[a-z]+evil"}, {"pattern": "ab"}, {"pattern": r"\s*"},
    {"pattern": "x" * 600},
])
def test_invalid_rules_in_redis_are_ignored_and_never_break_the_gate(bare, value):
    with Gate(bare) as gate:
        gate.set_rule("f-bad", value)
        gate.set_rule("f-good", {"pattern": PATTERN})
        wait_for_refresh()
        assert gate.get("/").status_code == 200
        assert gate.get(ATTACK).status_code == 403  # the valid rule next to the bad one still works
    assert gate.attack_rows() == [("wheel:f-good", "blocked")]


def test_a_dangerous_pattern_cannot_stop_ordinary_traffic(bare):
    with Gate(bare) as gate:
        gate.set_rule("f-evil", {"pattern": "(a+)+$"})
        wait_for_refresh()
        started = time.perf_counter()
        assert gate.get("/rest/products/search?q=" + "a" * 5_000 + "!").status_code == 200
        assert time.perf_counter() - started < 2.0


def test_a_rule_with_a_bad_id_is_ignored(bare):
    with Gate(bare) as gate:
        gate.set_rule("has space", {"pattern": PATTERN})
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 200


def test_unrelated_redis_keys_are_not_read_as_rules(bare):
    with Gate(bare) as gate:
        gate.client.portal.call(gate.redis.set, "rule:f-1", json.dumps({"pattern": PATTERN}))
        gate.client.portal.call(gate.redis.set, "wheel:other", json.dumps({"pattern": PATTERN}))
        wait_for_refresh()
        assert gate.get(ATTACK).status_code == 200


def test_an_absurd_number_of_rules_is_capped(bare):
    loader = LearnedRules(FakeAsyncRedis(), 1)
    import asyncio

    async def fill_and_load():
        for index in range(MAX_RULES + 25):
            await loader._redis.set(f"wheel:rule:f-{index:04d}", json.dumps({"pattern": f"frobnicate{index:04d} text"}))
        return await loader.current()

    assert len(asyncio.run(fill_and_load())) == MAX_RULES


# --- the full loop: a trap hit, a Wheel turn, then the Gate blocks the next one -------------

def test_the_wheel_teaches_the_gate_an_attack_it_did_not_know(settings):  # noqa: F811
    server = FakeServer()
    with Rig(settings, mode="on", redis=FakeAsyncRedis(server=server), learned_refresh=0.02) as rig:
        rig.get(rig.decoy.trap_paths[0])  # an attacker walks into the trap: the session is confirmed
        for member in xpath_family():  # then probes with a family of payloads nothing recognises
            assert rig.get(f"{member.path}?{member.query}").status_code == 200  # the decoy answers them
        new_variation = "/rest/products/search?q=' or count(/*)=99 or 'b'='b"
        assert rig.get(new_variation).status_code == 200  # still unknown: nothing blocks it yet

        summary = run_turn(
            WheelSettings(sqlite_path=rig.settings.sqlite_path, benign_size=300),
            store=RuleStore(FakeRedis(server=server)),
        )
        assert summary["rules_new"] == 1 and summary["families"] == 1 and summary["kept"] >= 5

        time.sleep(0.05)
        assert rig.get(new_variation).status_code == 403  # the next variation is blocked, even for this sticky client
        assert rig.get("/rest/products/search?q=apple").status_code == 200  # ordinary requests are not
    rules = [row for row in rig.rows("attacks", "rule, action") if row[0].startswith("wheel:")]
    assert rules == [(rules[0][0], "blocked")]
