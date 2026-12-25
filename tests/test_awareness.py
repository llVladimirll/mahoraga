"""Awareness levels (6d): when they rise and fall, what they change, and that one attacker cannot abuse them."""

import asyncio
import functools
import json
import sqlite3
from dataclasses import replace

import pytest
from fakeredis import FakeAsyncRedis
from redis.exceptions import ConnectionError as RedisConnectionError

from brain.brain import MIN_TIGHTENING, Brain
from decoy.backend import DecoyRequest
from decoy.faker_backend import FakerDecoy
from decoy.honeytoken import HoneytokenTracker
from decoy.schema import DefinitionError, parse_definition
from decoy.watch import DecoyWatch
from gate.awareness import (
    ALERT, CALM, CRITICAL, EVENTS_KEY, MAX_EVENTS, STATE_KEY, Awareness, Posture, Signals, level_for, posture_for,
    session_of,
)
from gate.config import Settings
from memory.awareness_log import AwarenessLog
from tests.test_brain_gate import ATTACK_URL, settings  # noqa: F401  (fixture)
from tests.test_decoy_routing import CLIENT_IP, KEY, RULE_URL, SHIPPED, UPSTREAM_BODY, Rig

BASE = Settings(upstream_url="http://upstream.test", upstream_timeout=5, log_level="WARNING", log_file=None)


def sync(test):
    """Run an async test with ``asyncio.run`` (the suite has no async plugin)."""
    @functools.wraps(test)
    def wrapper(*args, **kwargs):
        return asyncio.run(test(*args, **kwargs))
    return wrapper


class Clock:
    """Time the tests control."""

    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def tracker(settings_: Settings = BASE, **overrides):
    """An Awareness on a fresh fake Redis with a controllable clock; refresh 0 so every call looks again."""
    clock, redis, changes = Clock(), FakeAsyncRedis(), []
    config = replace(settings_, awareness_refresh_seconds=0, **overrides)
    awareness = Awareness(redis, config, on_change=lambda old, new, found: changes.append((old, new, found)), clock=clock)
    return awareness, clock, redis, changes


async def hostile(awareness: Awareness, *sessions: str, kind: str = "rule") -> None:
    for session in sessions:
        await awareness.note(session, kind)


# --- what level the signals call for -----------------------------------------------------

@pytest.mark.parametrize("signals,level", [
    (Signals(0, 0, 0), CALM),
    (Signals(1, 1, 0), CALM),
    (Signals(1, 500, 0), CALM),  # one source on its own, however noisy, is not enough
    (Signals(2, 2, 0), ALERT),
    (Signals(3, 9, 0), ALERT),
    (Signals(1, 1, 1), ALERT),  # one confirmed theft is enough for Alert...
    (Signals(1, 40, 3), ALERT),  # ...but never Critical on its own
    (Signals(2, 3, 1), CRITICAL),  # a theft plus a second source
    (Signals(4, 4, 0), CRITICAL),
    (Signals(9, 90, 0), CRITICAL),
])
def test_the_level_follows_distinct_sources_not_event_counts(signals, level):
    assert level_for(signals, BASE) == level


def test_one_source_can_never_reach_critical_however_much_it_does():
    assert level_for(Signals(sessions=1, events=10_000, thefts=10_000), BASE) == ALERT


def test_the_thresholds_are_configurable():
    strict = replace(BASE, awareness_alert_sessions=1, awareness_critical_sessions=2)
    assert level_for(Signals(1, 1, 0), strict) == ALERT and level_for(Signals(2, 2, 0), strict) == CRITICAL


def test_each_level_has_its_own_posture():
    assert posture_for(CALM, BASE) == Posture(CALM, 1.0, 1.0, False)
    alert, critical = posture_for(ALERT, BASE), posture_for(CRITICAL, BASE)
    assert (alert.block_factor, alert.rate_factor, alert.armed) == (0.9, 1.0, False)
    assert (critical.block_factor, critical.rate_factor, critical.armed) == (0.8, 0.25, True)


# --- rising and falling ------------------------------------------------------------------

@sync
async def test_a_quiet_firewall_is_calm():
    awareness, *_ = tracker()
    assert (await awareness.posture()).level == CALM


@sync
async def test_events_from_two_sessions_raise_alert_at_once():
    awareness, _, _, changes = tracker()
    await hostile(awareness, "a")
    assert (await awareness.posture()).level == CALM
    await hostile(awareness, "b")
    assert (await awareness.posture()).level == ALERT  # the next request sees it: no waiting for a refresh
    assert [(old, new) for old, new, _ in changes] == [(CALM, ALERT)]


@sync
async def test_a_confirmed_theft_raises_alert_on_its_own_but_not_critical():
    awareness, *_ = tracker()
    await hostile(awareness, "a", kind="honeytoken")
    assert (await awareness.posture()).level == ALERT
    await hostile(awareness, "a", "a", "a", kind="honeytoken")
    assert (await awareness.posture()).level == ALERT


@sync
async def test_four_sessions_raise_critical():
    awareness, *_ = tracker()
    await hostile(awareness, "a", "b", "c", "d")
    posture = await awareness.posture()
    assert posture.level == CRITICAL and posture.armed and posture.rate_factor < 1


@sync
async def test_one_noisy_attacker_does_not_raise_anything():
    awareness, *_ = tracker()
    await hostile(awareness, *["same-session"] * 200)
    assert (await awareness.posture()).level == CALM


@sync
async def test_a_raised_level_lasts_at_least_the_hold_time_even_when_events_age_out():
    awareness, clock, _, _ = tracker(awareness_window_seconds=60, awareness_hold_seconds=300)
    await hostile(awareness, "a", "b")
    assert (await awareness.posture()).level == ALERT
    clock.advance(120)  # the events are out of the window, but the hold has not passed
    assert (await awareness.posture()).level == ALERT
    clock.advance(200)  # 320 s since it was raised
    assert (await awareness.posture()).level == CALM


@sync
async def test_the_level_drops_one_step_at_a_time_and_always_returns_to_calm():
    awareness, clock, _, changes = tracker(awareness_window_seconds=60, awareness_hold_seconds=100)
    await hostile(awareness, "a", "b", "c", "d")
    assert (await awareness.posture()).level == CRITICAL
    clock.advance(150)
    assert (await awareness.posture()).level == ALERT  # not straight to Calm
    clock.advance(50)
    assert (await awareness.posture()).level == ALERT  # each step needs its own hold
    clock.advance(100)
    assert (await awareness.posture()).level == CALM
    assert [(old, new) for old, new, _ in changes] == [(CALM, CRITICAL), (CRITICAL, ALERT), (ALERT, CALM)]


@sync
async def test_a_level_cannot_get_stuck_if_its_state_is_lost():
    awareness, _, redis, _ = tracker()
    await hostile(awareness, "a", "b", "c", "d")
    assert (await awareness.posture()).level == CRITICAL
    await redis.delete(EVENTS_KEY, STATE_KEY)  # e.g. Redis restarted
    assert (await awareness.posture()).level == CALM


@sync
async def test_continuing_events_keep_the_level_up():
    awareness, clock, _, _ = tracker(awareness_window_seconds=60, awareness_hold_seconds=10)
    await hostile(awareness, "a", "b")
    for _ in range(5):
        clock.advance(40)
        await hostile(awareness, "a", "b")
        assert (await awareness.posture()).level == ALERT


@sync
async def test_events_older_than_the_window_do_not_count():
    awareness, clock, _, _ = tracker(awareness_window_seconds=60, awareness_hold_seconds=0)
    await hostile(awareness, "a")
    clock.advance(61)
    await hostile(awareness, "b")  # "a" has aged out: only one session is left
    assert (await awareness.posture()).level == CALM


@sync
async def test_a_state_that_was_damaged_counts_as_calm():
    awareness, _, redis, _ = tracker()
    await redis.set(STATE_KEY, "{not json")
    assert (await awareness.posture()).level == CALM
    await redis.set(STATE_KEY, json.dumps({"level": "panic", "since": "x"}))
    assert (await awareness.posture()).level == CALM


# --- how it is kept ----------------------------------------------------------------------

@sync
async def test_the_level_is_recomputed_at_most_every_refresh_seconds():
    clock, redis = Clock(), FakeAsyncRedis()
    awareness = Awareness(redis, replace(BASE, awareness_refresh_seconds=5), clock=clock)
    assert (await awareness.posture()).level == CALM
    await redis.zadd(EVENTS_KEY, {"a:rule:1": clock.now, "b:rule:2": clock.now})  # written behind its back
    assert (await awareness.posture()).level == CALM  # still the cached answer
    clock.advance(6)
    assert (await awareness.posture()).level == ALERT


@sync
async def test_a_flood_of_events_cannot_grow_redis_without_limit():
    awareness, _, redis, _ = tracker()
    for number in range(MAX_EVENTS + 300):
        await awareness.note(f"s{number}", "rule")
    assert await redis.zcard(EVENTS_KEY) <= MAX_EVENTS


@sync
async def test_events_expire_on_their_own():
    awareness, _, redis, _ = tracker(awareness_window_seconds=60)
    await awareness.note("a", "rule")
    assert 0 < await redis.ttl(EVENTS_KEY) <= 120


@sync
async def test_sessions_are_opaque_and_stable():
    assert session_of("203.0.113.9") == session_of("203.0.113.9") != session_of("203.0.113.10")
    assert "203" not in session_of("203.0.113.9")
    awareness, _, redis, _ = tracker()
    await awareness.note(session_of("203.0.113.9"), "rule")
    stored = [member.decode() for member in await redis.zrange(EVENTS_KEY, 0, -1)]
    assert stored and not any("203.0.113.9" in member for member in stored)


class BrokenRedis:
    """Every call fails, as if Redis were down."""

    def pipeline(self, **kwargs):
        raise RedisConnectionError("down")

    async def zrangebyscore(self, *args):
        raise RedisConnectionError("down")

    async def get(self, *args):
        raise RedisConnectionError("down")


@sync
async def test_a_redis_outage_never_raises_and_keeps_the_last_level():
    awareness, clock, redis, _ = tracker()
    await hostile(awareness, "a", "b")
    assert (await awareness.posture()).level == ALERT
    awareness._redis = BrokenRedis()
    await awareness.note("c", "rule")  # no exception
    clock.advance(1)
    assert (await awareness.posture()).level == ALERT  # the last known level, not Calm


@sync
async def test_a_redis_outage_at_the_start_means_calm():
    awareness = Awareness(BrokenRedis(), BASE, clock=Clock())
    assert (await awareness.posture()).level == CALM


@sync
async def test_a_failing_history_hook_does_not_change_the_level(caplog):
    clock, redis = Clock(), FakeAsyncRedis()

    def explode(*args):
        raise RuntimeError("disk full")

    awareness = Awareness(redis, replace(BASE, awareness_refresh_seconds=0), on_change=explode, clock=clock)
    await hostile(awareness, "a", "b")
    assert (await awareness.posture()).level == ALERT and "could not record" in caplog.text


@sync
async def test_the_change_hook_reports_what_the_level_was_based_on():
    awareness, _, _, changes = tracker()
    await hostile(awareness, "a", "b", kind="rule")
    await hostile(awareness, "c", kind="honeytoken")
    await awareness.posture()
    assert changes == [(CALM, CRITICAL, Signals(sessions=3, events=3, thefts=1))]


def test_level_changes_are_kept_without_any_address(tmp_path):
    history = AwarenessLog(str(tmp_path / "a.db"))
    history.record(CALM, ALERT, 2, 5, 0)
    history.record(ALERT, CRITICAL, 4, 12, 1)
    rows = history.recent()
    assert [(r["from_level"], r["to_level"], r["sessions"]) for r in rows] == [(ALERT, CRITICAL, 4), (CALM, ALERT, 2)]
    with sqlite3.connect(tmp_path / "a.db") as conn:
        columns = [row[1] for row in conn.execute("PRAGMA table_info(awareness_changes)")]
    assert "client_ip" not in columns and "session" not in columns


# --- the Brain gets stricter, but only within bounds -------------------------------------

def test_tightening_lowers_both_thresholds_and_is_clamped(trained):
    brain = Brain.load(trained[0])
    path, query = "/rest/products/search", "q=1%20OR%201%3D1"
    score = brain.assess(path, query, "").score
    threshold = brain._models.block
    assert score is not None and threshold is not None
    brain._models = replace(brain._models, block=score / 0.95)  # just out of reach when calm
    assert brain.assess(path, query, "").verdict != "attack"
    assert brain.assess(path, query, "", tighten=0.9).verdict == "attack"
    assert brain.assess(path, query, "", tighten=1.0).verdict != "attack"
    assert brain.assess(path, query, "", tighten=5.0).verdict != "attack"  # it can never loosen
    # a factor below the floor behaves like the floor: 0.8 * (score / 0.7) is above the score
    brain._models = replace(brain._models, block=score / 0.7)
    assert brain.assess(path, query, "", tighten=0.01).verdict != "attack"
    assert MIN_TIGHTENING == 0.8


# --- settings ----------------------------------------------------------------------------

@pytest.mark.parametrize("env", [
    {"AWARENESS_ALERT_FACTOR": "0.5", "AWARENESS_CRITICAL_FACTOR": "0.5"},  # below the 80 % floor
    {"AWARENESS_CRITICAL_FACTOR": "0.95"},  # Critical must not be gentler than Alert
    {"AWARENESS_ALERT_FACTOR": "1.2"},
    {"AWARENESS_CRITICAL_RATE_FACTOR": "0"}, {"AWARENESS_CRITICAL_RATE_FACTOR": "1.5"},
    {"AWARENESS_ALERT_SESSIONS": "0"},
    {"AWARENESS_ALERT_SESSIONS": "4", "AWARENESS_CRITICAL_SESSIONS": "4"},
    {"AWARENESS_ALERT_SESSIONS": "1", "AWARENESS_CRITICAL_SESSIONS": "1"},  # one source alone could reach Critical
    {"AWARENESS_WINDOW_SECONDS": "0"}, {"AWARENESS_HOLD_SECONDS": "-1"}, {"AWARENESS_REFRESH_SECONDS": "-1"},
])
def test_unsafe_awareness_settings_are_refused(monkeypatch, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(ValueError):
        Settings.from_env()


def test_awareness_settings_come_from_the_environment(monkeypatch):
    for key, value in {"AWARENESS": "off", "AWARENESS_ALERT_FACTOR": "0.85", "AWARENESS_CRITICAL_SESSIONS": "6",
                       "AWARENESS_HOLD_SECONDS": "30"}.items():
        monkeypatch.setenv(key, value)
    config = Settings.from_env()
    assert (config.awareness_enabled, config.awareness_alert_factor, config.awareness_critical_sessions,
            config.awareness_hold_seconds) == (False, 0.85, 6, 30)


def test_the_defaults_are_the_documented_ones(monkeypatch):
    for key in [k for k in __import__("os").environ if k.startswith("AWARENESS")]:
        monkeypatch.delenv(key)
    config = Settings.from_env()
    assert (config.awareness_enabled, config.awareness_alert_sessions, config.awareness_critical_sessions) == (True, 2, 4)
    assert (config.awareness_alert_factor, config.awareness_critical_factor, config.awareness_critical_rate_factor) == (0.9, 0.8, 0.25)
    assert (config.awareness_window_seconds, config.awareness_hold_seconds) == (600, 300)


# --- extra traps in the decoy ------------------------------------------------------------

def decoy() -> FakerDecoy:
    return FakerDecoy.load(SHIPPED, KEY)


def ask(backend: FakerDecoy, path: str, *, armed: bool = False, method: str = "GET"):
    return backend.handle(DecoyRequest(method, path, "s1", armed))


def test_the_extra_traps_are_live_only_when_armed():
    backend = decoy()
    extra = backend.armed_trap_paths[0]
    assert ask(backend, extra, armed=False).signal is None  # just an unknown path
    assert ask(backend, extra, armed=True).signal == "trap-hit"
    assert ask(backend, extra.upper() + "/", armed=True).signal == "trap-hit"


def test_the_normal_traps_work_armed_or_not():
    backend = decoy()
    assert ask(backend, backend.trap_paths[0]).signal == "trap-hit"
    assert ask(backend, backend.trap_paths[0], armed=True).signal == "trap-hit"


def test_extra_trap_names_are_random_per_install_and_differ_from_the_normal_ones():
    first, other = decoy(), FakerDecoy.load(SHIPPED, b"x" * 32)
    assert first.armed_trap_paths != other.armed_trap_paths
    assert not set(first.armed_trap_paths) & set(first.trap_paths)
    assert all(len(path.split("-")[-1].split(".")[0]) == 8 for path in first.armed_trap_paths)


def test_robots_txt_advertises_the_extra_traps_only_when_armed():
    backend = decoy()
    calm, armed = ask(backend, "/robots.txt").body.decode(), ask(backend, "/robots.txt", armed=True).body.decode()
    assert backend.trap_paths[0] in calm and backend.trap_paths[0] in armed
    assert not any(path in calm for path in backend.armed_trap_paths)
    assert all(path in armed for path in backend.armed_trap_paths)


def test_the_extra_trap_paths_are_not_in_the_repository():
    text = SHIPPED.read_text()
    assert "{hex}" in text and "armed_traps" in text


def definition(**overrides):
    document = {"app": "x", "traps": ["/t-{hex}"], "armed_traps": ["/a-{hex}"], "endpoints": [
        {"path": "/robots.txt", "response": {"type": "text", "body": "x {trap:0}", "armed_body": "x {trap:0} {armed_trap:0}"}}]}
    return parse_definition({**document, **overrides})


def test_a_definition_with_extra_traps_is_accepted():
    parsed = definition()
    assert parsed.armed_trap_templates == ("/a-{hex}",)


def test_a_definition_without_extra_traps_still_works():
    assert parse_definition({"app": "x", "endpoints": []}).armed_trap_templates == ()


@pytest.mark.parametrize("overrides", [
    {"armed_traps": ["/t-{hex}"]},  # the same template in both lists
    {"armed_traps": ["/robots.txt"]},  # an extra trap that is a real endpoint
    {"armed_traps": ["no-slash"]},
    {"armed_traps": [f"/a{i}" for i in range(11)]},
    {"endpoints": [{"path": "/robots.txt", "response": {"type": "text", "body": "x {armed_trap:0}"}}]},  # advertised early
    {"endpoints": [{"path": "/robots.txt", "response": {"type": "text", "body": "x", "armed_body": "{armed_trap:3}"}}]},
    {"endpoints": [{"path": "/robots.txt", "response": {"type": "text", "body": "x", "armed_body": 5}}]},
])
def test_unsafe_extra_trap_definitions_are_refused(overrides):
    with pytest.raises(DefinitionError):
        definition(**overrides)


def test_the_gate_watches_the_extra_traps_only_when_armed():
    backend = decoy()
    watch = DecoyWatch(backend.trap_paths, HoneytokenTracker(KEY), backend.armed_trap_paths)
    extra = backend.armed_trap_paths[0]
    assert not watch.is_trap(extra) and watch.is_trap(extra, armed=True)
    assert watch.is_trap(backend.trap_paths[0]) and watch.is_trap(backend.trap_paths[0], armed=True)
    assert not watch.is_trap("/rest/products", armed=True)


# --- in the Gate -------------------------------------------------------------------------

def lab(settings, awareness_settings=None, **kwargs):  # noqa: F811
    """A Gate with decoy on, awareness on and a clock the test controls."""
    clock = Clock()

    def build(redis, config):
        history = AwarenessLog(config.sqlite_path)
        return Awareness(redis, replace(config, awareness_refresh_seconds=0), clock=clock,
                         on_change=lambda old, new, found: history.record(old, new, found.sessions, found.events, found.thefts))

    return Rig(settings, mode=kwargs.pop("mode", "on"), awareness_for=build, **kwargs), clock


def kinds(rig: Rig) -> list[str]:
    """The kinds of hostile event recorded so far. Call it inside ``with rig:``."""
    members = rig.client.portal.call(rig.redis.zrange, EVENTS_KEY, 0, -1)
    return sorted(m.decode().split(":")[1] for m in members)


def test_a_blocked_rule_hit_counts_as_a_hostile_event(settings):  # noqa: F811
    rig, _ = lab(settings)
    with rig:
        assert rig.get(RULE_URL).status_code == 403
        assert kinds(rig) == ["rule"]


def test_a_trap_hit_and_a_stolen_honeytoken_count_too(settings):  # noqa: F811
    rig, _ = lab(settings)
    with rig:
        rig.get(rig.decoy.trap_paths[0])
        rig.get("/rest/user/whoami", headers={"Authorization": f"Bearer {HoneytokenTracker(KEY).mint('x', nonce=1, now=0)}"})
        assert kinds(rig) == ["honeytoken", "trap"]


def test_only_a_confident_brain_attack_counts_not_an_uncertain_one(settings):  # noqa: F811
    rig, _ = lab(settings, mode="off", confident=1.0, brain_mode="shadow")  # nothing is confident; the decoy is off
    with rig:
        rig.get(ATTACK_URL)
        assert ("brain:pattern", "shadow-block") in [(r, a) for r, a, _ in rig.rows()]  # the model did call it an attack
        assert kinds(rig) == []
    rig, _ = lab(settings, confident=0.0001, brain_mode="shadow")
    with rig:
        rig.get(ATTACK_URL)
        assert kinds(rig) == ["brain"]


def test_throttles_and_ordinary_traffic_are_not_hostile_events(settings):  # noqa: F811
    rig, _ = lab(settings, rate_limit_requests=2)
    with rig:
        for _ in range(5):
            rig.get("/rest/products/search?q=apple")
        assert kinds(rig) == []


def test_one_client_alone_cannot_raise_the_level_however_often_it_is_blocked(settings):  # noqa: F811
    rig, _ = lab(settings, ban_after_blocks=1000)
    with rig:
        for _ in range(30):
            rig.get(RULE_URL)
        for _ in range(10):
            rig.get(rig.decoy.trap_paths[0])
        assert rig.client.portal.call(rig.awareness.posture).level == CALM


def test_level_changes_reach_the_audit_table(settings):  # noqa: F811
    rig, _ = lab(settings)
    with rig:
        rig.client.portal.call(hostile, rig.awareness, "a", "b")
        rig.get("/")  # the next request is what notices
    assert rig.rows("awareness_changes", "from_level, to_level, sessions, thefts") == [(CALM, ALERT, 2, 0)]


def test_with_awareness_off_nothing_is_counted_and_nothing_changes(settings):  # noqa: F811
    rig = Rig(settings, mode="on", awareness_enabled=False)
    with rig:
        assert rig.get(RULE_URL).status_code == 403
        assert rig.get("/rest/products/search?q=apple").text == UPSTREAM_BODY
        keys = rig.client.portal.call(rig.redis.keys, "awareness:*")
    assert keys == []


def request_score(settings_) -> float:  # noqa: F811
    brain = Brain.load(settings_.model_dir)
    score = brain.assess("/rest/products/search", "q=1%20OR%201%3D1", "").score
    assert score is not None
    return score


def test_alert_makes_the_brain_stricter_so_a_borderline_request_is_now_an_attack(settings):  # noqa: F811
    threshold = request_score(settings) / 0.95  # just out of reach when calm
    rig, _ = lab(settings, mode="off", brain_mode="enforce", block_threshold=threshold)
    with rig:
        assert rig.get(ATTACK_URL).status_code == 200  # calm: not an attack
        rig.client.portal.call(hostile, rig.awareness, "a", "b")
        assert rig.get(ATTACK_URL).status_code == 403  # alert: the same request is blocked


def test_borderline_requests_go_to_the_decoy_at_alert_when_it_is_on(settings):  # noqa: F811
    threshold = request_score(settings) / 0.95
    rig, _ = lab(settings, mode="on", confident=1.0, block_threshold=threshold)
    with rig:
        assert rig.get(ATTACK_URL).text == UPSTREAM_BODY
        rig.client.portal.call(rig.redis.flushall)
        rig.client.portal.call(hostile, rig.awareness, "a", "b")
        response = rig.get(ATTACK_URL)
    assert response.text != UPSTREAM_BODY and ("decoy:uncertain-attack", "decoyed", "attack") in rig.rows()


def test_critical_tightens_a_little_more_than_alert(settings):  # noqa: F811
    threshold = request_score(settings) / 0.85  # out of reach calm and at alert (0.9), within reach at critical (0.8)
    rig, _ = lab(settings, mode="off", brain_mode="enforce", block_threshold=threshold)
    with rig:
        rig.client.portal.call(hostile, rig.awareness, "a", "b")
        assert rig.get(ATTACK_URL).status_code == 200  # alert is not enough
        rig.client.portal.call(hostile, rig.awareness, "c", "d")
        assert rig.get(ATTACK_URL).status_code == 403  # critical is


def test_back_to_calm_the_brain_is_normal_again(settings):  # noqa: F811
    threshold = request_score(settings) / 0.95
    rig, clock = lab(settings, mode="off", brain_mode="enforce", block_threshold=threshold,
                     awareness_window_seconds=60, awareness_hold_seconds=0)
    with rig:
        rig.client.portal.call(hostile, rig.awareness, "a", "b")
        assert rig.get(ATTACK_URL).status_code == 403
        rig.client.portal.call(rig.redis.delete, "ban:" + CLIENT_IP, "strikes:" + CLIENT_IP)
        clock.advance(120)
        assert rig.get(ATTACK_URL).status_code == 200


def test_critical_cuts_the_rate_limit_only_for_clients_that_are_already_suspicious(settings):  # noqa: F811
    rig, _ = lab(settings, mode="off", rate_limit_requests=20, ban_after_blocks=1000)  # critical allows 5
    with rig:
        rig.client.portal.call(hostile, rig.awareness, "a", "b", "c", "d")
        statuses = [rig.get("/rest/products/search?q=apple").status_code for _ in range(8)]
        assert statuses == [200] * 8  # an innocent client keeps the normal limit
        rig.client.portal.call(rig.redis.delete, f"rate:{CLIENT_IP}")
        rig.get(RULE_URL)  # now it has a strike
        later = [rig.get("/rest/products/search?q=apple").status_code for _ in range(8)]
    assert 429 in later and later.index(429) <= 5
    assert ("rate-limit:critical", "throttled") in [(r, a) for r, a, _ in rig.rows()]


def test_a_client_on_the_decoy_is_also_rate_cut_at_critical(settings):  # noqa: F811
    rig, _ = lab(settings, mode="on", confident=1.0, rate_limit_requests=20)
    with rig:
        rig.get(ATTACK_URL)  # onto the decoy
        rig.client.portal.call(hostile, rig.awareness, "a", "b", "c", "d")
        statuses = [rig.get("/").status_code for _ in range(10)]
    assert 429 in statuses


def test_the_normal_limit_still_applies_at_every_level(settings):  # noqa: F811
    rig, _ = lab(settings, mode="off", rate_limit_requests=6)
    with rig:
        rig.client.portal.call(hostile, rig.awareness, "a", "b", "c", "d")
        statuses = [rig.get("/").status_code for _ in range(9)]
    assert statuses.count(429) == 3  # 6 allowed, as always, for a client with no strike


def test_extra_traps_are_ignored_while_calm_and_live_at_critical(settings):  # noqa: F811
    rig, _ = lab(settings, mode="on")
    extra = rig.decoy.armed_trap_paths[0]
    with rig:
        calm = rig.get(extra)
        assert calm.text == UPSTREAM_BODY and rig.upstream.paths == [extra]  # an ordinary unknown path
        assert kinds(rig) == []
        rig.client.portal.call(hostile, rig.awareness, "a", "b", "c", "d")
        armed = rig.get(extra)
    assert armed.text != UPSTREAM_BODY and "decoy:trap" in [row[0] for row in rig.rows()]
    assert rig.spy.seen[-1].headers.get("x-mahoraga-armed") == "1"


def test_the_decoy_is_told_to_arm_only_at_critical(settings):  # noqa: F811
    rig, _ = lab(settings, mode="on", confident=1.0)
    with rig:
        rig.get(ATTACK_URL)  # onto the decoy
        rig.get("/api/Products")
        assert "x-mahoraga-armed" not in rig.spy.seen[-1].headers
        rig.client.portal.call(hostile, rig.awareness, "a", "b")  # alert is not enough
        rig.get("/api/Products")
        assert "x-mahoraga-armed" not in rig.spy.seen[-1].headers
        rig.client.portal.call(hostile, rig.awareness, "c", "d")
        rig.get("/api/Products")
        assert rig.spy.seen[-1].headers.get("x-mahoraga-armed") == "1"


def test_the_decoy_still_sees_only_the_path_session_and_alert_state(settings):  # noqa: F811
    rig, _ = lab(settings, mode="on", confident=1.0)
    with rig:
        rig.client.portal.call(hostile, rig.awareness, "a", "b", "c", "d")
        rig.get(ATTACK_URL + "&password=hunter2", headers={"Cookie": "sid=abc", "Authorization": "Bearer xyz"})
    seen = rig.spy.seen[-1]
    assert seen.url.query == b"" and set(seen.headers) <= {"host", "x-mahoraga-session", "x-mahoraga-armed", "accept", "accept-encoding", "connection", "user-agent"}
    assert b"hunter2" not in seen.content and "abc" not in str(seen.headers)


# --- the Wheel's read-only view ----------------------------------------------------------

def test_the_wheel_and_the_gate_use_the_same_keys():
    from wheel import awareness_view

    assert (awareness_view.STATE_KEY, awareness_view.EVENTS_KEY) == (STATE_KEY, EVENTS_KEY)


def test_the_wheel_reads_the_level_the_gate_decided():
    from fakeredis import FakeRedis

    from wheel import awareness_view

    async def decide() -> tuple[FakeAsyncRedis, Awareness]:
        awareness, _, redis, _ = tracker(awareness_window_seconds=600)
        await awareness.note("a", "rule")
        await awareness.note("b", "honeytoken")
        await awareness.posture()
        return redis, awareness

    redis, _ = asyncio.run(decide())
    # The Wheel uses the sync client; copy what the Gate wrote into one the Wheel can read.
    sync_redis = FakeRedis()
    asyncio.run(_copy(redis, sync_redis))
    state = awareness_view.read(sync_redis, 10**11)  # a window wide enough for the test clock's timestamps
    assert (state["level"], state["sessions"], state["thefts"]) == (CRITICAL, 2, 1) and state["since"]  # theft + 2nd source


async def _copy(source, target) -> None:
    for key in (EVENTS_KEY,):
        for member, score in await source.zrange(key, 0, -1, withscores=True):
            target.zadd(key, {member: score})
    target.set(STATE_KEY, await source.get(STATE_KEY))


def test_the_wheel_reports_calm_when_there_is_no_state_and_unknown_when_redis_is_down():
    from fakeredis import FakeRedis

    from wheel import awareness_view

    assert awareness_view.read(FakeRedis(), 600)["level"] == "calm"

    class Down:
        def get(self, *a):
            raise __import__("redis").exceptions.ConnectionError("down")

    assert awareness_view.read(Down(), 600)["level"] == "unknown"


def test_a_damaged_state_reads_as_calm_for_the_wheel_too():
    from fakeredis import FakeRedis

    from wheel import awareness_view

    redis = FakeRedis()
    redis.set(STATE_KEY, "{broken")
    assert awareness_view.read(redis, 600)["level"] == "calm"


@sync
async def test_a_new_hostile_event_is_seen_by_the_very_next_request_even_between_refreshes():
    clock, redis = Clock(), FakeAsyncRedis()
    awareness = Awareness(redis, replace(BASE, awareness_refresh_seconds=60), clock=clock)
    assert (await awareness.posture()).level == CALM
    await hostile(awareness, "a", "b")  # no time has passed: escalation must not wait for the refresh
    assert (await awareness.posture()).level == ALERT


def test_the_decoy_arms_only_on_an_explicit_one():
    from fastapi.testclient import TestClient

    from decoy.backend import DecoyBackend, DecoyResponse
    from decoy.main import create_app as create_decoy

    seen: list[bool] = []

    class Recorder(DecoyBackend):
        def handle(self, request: DecoyRequest) -> DecoyResponse:
            seen.append(request.armed)
            return DecoyResponse(200, "text/plain", b"x")

    client = TestClient(create_decoy(Recorder()))
    for value in ("1", "0", "true", "", None):
        client.get("/x", headers={} if value is None else {"x-mahoraga-armed": value})
    assert seen == [True, False, False, False, False]
