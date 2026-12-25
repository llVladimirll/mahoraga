"""Routing to the decoy: tiers, stickiness, shadow mode, failure fallback and privacy."""

import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from brain.brain import Brain
from decoy.faker_backend import FakerDecoy
from decoy.honeytoken import HoneytokenTracker
from decoy.main import create_app as create_decoy_app
from decoy.watch import DecoyWatch
from gate.config import Settings
from gate.decoy_client import DecoyUnavailable, RemoteDecoy
from gate.main import create_app
from tests.test_brain_gate import ATTACK_URL, UNUSUAL_URL, settings  # noqa: F401  (fixture)

SHIPPED = Path(__file__).parent.parent / "decoy" / "definitions" / "juice-shop.yaml"
KEY = b"k" * 32
CLIENT_IP = "testclient"  # what Starlette's TestClient reports as the peer
UPSTREAM_BODY = "real app"
RULE_URL = "/rest/products/search?q=%27%20UNION%20SELECT%20NULL--"  # a fixed rule blocks this


class Upstream:
    """The real app, recording what reaches it."""

    def __init__(self) -> None:
        self.paths: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        return httpx.Response(200, text=UPSTREAM_BODY)


class Spy(httpx.AsyncBaseTransport):
    """Wraps the decoy app's transport and remembers each request it was sent."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner, self.seen = inner, []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return await self.inner.handle_async_request(request)


class Rig:
    """A Gate wired to a real decoy app, in process, with a recording upstream."""

    def __init__(self, settings: Settings, *, mode: str, brain_mode: str = "enforce", confident: float = 1.0,
                 sticky: int = 600, only_unusual: bool = False, decoy_transport: httpx.AsyncBaseTransport | None = None,
                 redis: FakeAsyncRedis | None = None, learned_refresh: float = 10.0,
                 with_watch: bool = True, definition: Path = SHIPPED, block_threshold: float | None = None,
                 awareness_for=None, **settings_overrides) -> None:
        self.settings = replace(settings, decoy_mode=mode, brain_mode=brain_mode,
                                brain_confident_threshold=confident, decoy_sticky_seconds=sticky,
                                learned_rules_refresh_seconds=learned_refresh, **settings_overrides)
        self.upstream = Upstream()
        self.redis = redis or FakeAsyncRedis()
        self.decoy = FakerDecoy.load(definition, KEY)
        self.spy = Spy(decoy_transport or httpx.ASGITransport(app=create_decoy_app(self.decoy)))
        self.watch = (DecoyWatch(self.decoy.trap_paths, HoneytokenTracker(KEY), self.decoy.armed_trap_paths)
                      if with_watch else None)
        # only_unusual: raise the pattern threshold out of reach so just the anomaly detector can object
        brain = Brain.load(self.settings.model_dir, block_threshold=1.1 if only_unusual else block_threshold)
        self.awareness = awareness_for(self.redis, self.settings) if awareness_for else None
        self.client = TestClient(create_app(
            self.settings, transport=httpx.MockTransport(self.upstream), redis=self.redis, brain=brain,
            watch=self.watch, decoy=RemoteDecoy("http://decoy.test", 3, transport=self.spy),
            awareness=self.awareness))

    def __enter__(self) -> "Rig":
        self.client.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self.client.__exit__(*exc)

    def get(self, path: str, **kwargs) -> httpx.Response:
        return self.client.get(path, **kwargs)

    def rows(self, table: str = "attacks", columns: str = "rule, action, verdict") -> list[tuple]:
        with sqlite3.connect(self.settings.sqlite_path) as conn:
            return conn.execute(f"SELECT {columns} FROM {table} ORDER BY id").fetchall()


def fake_answer(response: httpx.Response) -> bool:
    return response.status_code == 200 and UPSTREAM_BODY not in response.text


# --- tiers -------------------------------------------------------------------------------

def test_an_unusual_request_is_answered_by_the_decoy_not_the_real_app(settings):  # noqa: F811
    with Rig(settings, mode="on", only_unusual=True) as rig:
        response = rig.get(UNUSUAL_URL.replace("/x", "/rest/products"))
    assert UPSTREAM_BODY not in response.text and rig.upstream.paths == []
    assert ("decoy:unusual", "decoyed", "unusual") in rig.rows()


def test_an_uncertain_attack_goes_to_the_decoy_instead_of_being_blocked(settings):  # noqa: F811
    with Rig(settings, mode="on", confident=1.0) as rig:  # nothing scores 1.0, so every attack is uncertain
        response = rig.get(ATTACK_URL)
    assert fake_answer(response) and rig.upstream.paths == []
    assert rig.rows() == [("decoy:uncertain-attack", "decoyed", "attack")]


def test_a_confident_attack_is_blocked_and_never_reaches_the_decoy(settings):  # noqa: F811
    with Rig(settings, mode="on", confident=0.0001) as rig:
        assert rig.get(ATTACK_URL).status_code == 403
    assert rig.spy.seen == [] and rig.rows() == [("brain:pattern", "blocked", "attack")]


def test_a_fixed_rule_hit_is_always_blocked_even_for_a_client_on_the_decoy(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)  # sends this client to the decoy
        assert rig.get(RULE_URL).status_code == 403
    assert rig.spy.seen and ("sqli-union-select", "blocked", None) in [(r, a, None) for r, a, _ in rig.rows()]


def test_normal_requests_go_to_the_real_app(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        response = rig.get("/rest/products/search?q=apple")
    assert response.text == UPSTREAM_BODY and rig.spy.seen == [] and rig.rows() == []


# --- stickiness --------------------------------------------------------------------------

def test_a_client_stays_on_the_decoy_for_the_sticky_window(settings):  # noqa: F811
    with Rig(settings, mode="on", sticky=600) as rig:
        rig.get(ATTACK_URL)
        for path in ("/", "/api/Products/2", "/rest/products/search?q=apple"):
            assert UPSTREAM_BODY not in rig.get(path).text  # even plainly normal requests
        assert rig.upstream.paths == []
        assert 0 < rig.client.portal.call(rig.redis.ttl, f"decoy:{CLIENT_IP}") <= 600


def test_the_client_returns_to_the_real_app_when_the_window_ends(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)
        rig.client.portal.call(rig.redis.delete, f"decoy:{CLIENT_IP}")  # what expiry does
        assert rig.get("/").text == UPSTREAM_BODY


def test_decoy_data_is_coherent_across_a_decoy_session(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)
        first = rig.get("/rest/products").text
        assert rig.get("/rest/products").text == first
        assert rig.get("/api/Products/1").json()["data"] == rig.get("/rest/products/search").json()["data"][0]


def test_a_redis_outage_turns_off_stickiness_but_not_the_decoy(settings):  # noqa: F811
    from redis.exceptions import ConnectionError as RedisConnectionError

    class DownRedis(FakeAsyncRedis):
        async def exists(self, *a, **k):
            raise RedisConnectionError("down")

        async def set(self, *a, **k):
            raise RedisConnectionError("down")

        async def incr(self, *a, **k):
            raise RedisConnectionError("down")

    with Rig(settings, mode="on") as rig:
        rig.client.app.state.firewall._store._redis = DownRedis()
        assert fake_answer(rig.get(ATTACK_URL))
        assert rig.get("/").text == UPSTREAM_BODY  # not sticky, but nothing broke


# --- traps and honeytokens ---------------------------------------------------------------

def test_a_trap_hit_is_answered_by_the_decoy_and_sticks(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        trap = rig.decoy.trap_paths[0]
        assert fake_answer(rig.get(trap)) and rig.get("/").text != UPSTREAM_BODY
    assert ("decoy:trap", "trap-hit", "attacker-confirmed") in rig.rows()


def test_using_a_stolen_honeytoken_sends_the_client_to_the_decoy(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        token = HoneytokenTracker(KEY).mint("someone", nonce=1, now=0)
        response = rig.get("/rest/user/whoami", headers={"Authorization": f"Bearer {token}"})
    assert UPSTREAM_BODY not in response.text
    assert ("decoy:honeytoken", "honeytoken-used", "theft-confirmed") in rig.rows()


# --- shadow and off ----------------------------------------------------------------------

def test_shadow_mode_only_notes_where_requests_would_go(settings):  # noqa: F811
    with Rig(settings, mode="shadow", brain_mode="shadow", only_unusual=True) as rig:
        assert rig.get(UNUSUAL_URL.replace("/x", "/rest/products")).text == UPSTREAM_BODY
    with Rig(settings, mode="shadow", brain_mode="shadow") as attack_rig:
        assert attack_rig.get(ATTACK_URL).text == UPSTREAM_BODY
    assert rig.spy.seen == [] and attack_rig.spy.seen == []
    assert ("decoy:unusual", "would-decoy") in [(rule, action) for rule, action, _ in rig.rows()]
    assert ("decoy:uncertain-attack", "would-decoy") in [(rule, action) for rule, action, _ in attack_rig.rows()]
    assert {source for (source,) in rig.rows("samples", "source")} == {"shadow"}


def test_shadow_mode_still_blocks_what_enforce_mode_would_block(settings):  # noqa: F811
    with Rig(settings, mode="shadow", brain_mode="enforce") as rig:
        assert rig.get(ATTACK_URL).status_code == 403  # decoy shadow changes nothing about blocking


def test_with_the_decoy_off_nothing_is_routed_or_sampled(settings):  # noqa: F811
    with Rig(settings, mode="off", brain_mode="shadow") as rig:
        assert rig.get(ATTACK_URL).text == UPSTREAM_BODY
    assert rig.spy.seen == [] and rig.rows("samples", "id") == []


def test_mode_on_without_the_install_key_acts_as_off(settings, caplog):  # noqa: F811
    with Rig(settings, mode="on", brain_mode="shadow", with_watch=False) as rig:
        assert rig.get(ATTACK_URL).text == UPSTREAM_BODY
    assert rig.spy.seen == [] and "needs the install key" in caplog.text


# --- when the decoy cannot answer --------------------------------------------------------

class Down(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("decoy is down")


def test_an_unusual_request_is_forwarded_if_the_decoy_is_down(settings):  # noqa: F811
    with Rig(settings, mode="on", only_unusual=True, decoy_transport=Down()) as rig:
        response = rig.get(UNUSUAL_URL.replace("/x", "/rest/products"))
    assert response.text == UPSTREAM_BODY and ("decoy:unavailable", "decoy-unavailable", None) in rig.rows()


def test_an_attack_is_still_blocked_if_the_decoy_is_down(settings):  # noqa: F811
    """A broken decoy must never make the firewall more permissive than with the decoy off."""
    with Rig(settings, mode="on", brain_mode="enforce", decoy_transport=Down()) as rig:
        assert rig.get(ATTACK_URL).status_code == 403
    assert rig.upstream.paths == []
    assert [row[1] for row in rig.rows()] == ["decoyed", "decoy-unavailable", "blocked"]


def test_a_sticky_client_is_still_blocked_if_the_decoy_goes_down(settings):  # noqa: F811
    """Stickiness skips the Brain, so the decoy's failure must still fall back to what the Brain would do."""
    with Rig(settings, mode="on", brain_mode="enforce") as rig:
        rig.client.portal.call(rig.redis.set, f"decoy:{CLIENT_IP}", 1)  # already sticky
        rig.spy.inner = Down()  # the decoy dies
        assert rig.get(ATTACK_URL).status_code == 403
        assert rig.get("/rest/products/search?q=apple").text == UPSTREAM_BODY  # normal traffic still flows
    assert rig.upstream.paths == ["/rest/products/search"]


def test_a_decoy_server_error_counts_as_unavailable(settings):  # noqa: F811
    class Broken(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            return httpx.Response(500, text="oops")

    with Rig(settings, mode="on", only_unusual=True, decoy_transport=Broken()) as rig:
        assert rig.get(UNUSUAL_URL.replace("/x", "/rest/products")).text == UPSTREAM_BODY


# --- what the decoy is allowed to see ----------------------------------------------------

def test_the_decoy_is_sent_only_a_method_a_path_and_an_opaque_session(settings):  # noqa: F811
    with Rig(settings, mode="on", only_unusual=True) as rig:
        rig.client.post(
            "/rest/user/login?email=real.user@gmail.com&password=hunter2" + "&q=" + "%2525" * 40 + "AAAA" * 30,
            json={"email": "real.user@gmail.com", "password": "hunter2"},
            headers={"Authorization": "Bearer abc.def.ghi", "Cookie": "sid=SECRET-COOKIE"})
        sent = rig.spy.seen[0]
    assert sent.url.query == b"" and sent.content == b"" and sent.method == "POST"
    assert set(sent.headers) <= {"host", "x-mahoraga-session", "accept", "accept-encoding", "connection",
                                 "user-agent", "content-length"}
    assert sent.headers.get("content-length", "0") == "0"
    assert "authorization" not in sent.headers and "cookie" not in sent.headers
    session = sent.headers["x-mahoraga-session"]
    assert len(session) == 16 and CLIENT_IP not in session  # opaque, not the address


def test_paths_with_special_characters_reach_the_decoy_intact(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)
        rig.get("/a%3Fb%23c/d%20e")
    sent = rig.spy.seen[-1]
    assert sent.url.query == b"" and sent.url.raw_path == b"/a%3Fb%23c/d%20e"  # not read as a query or fragment


# --- samples -----------------------------------------------------------------------------

def test_samples_are_saved_scrubbed_and_without_the_client_address(settings):  # noqa: F811
    with Rig(settings, mode="on", only_unusual=True) as rig:
        rig.client.post(
            "/rest/user/login?token=SECRETTOKEN123&q=" + "%2525" * 40 + "AAAA" * 30,
            json={"email": "real.user@gmail.com", "password": "hunter2"})
    stored = json.dumps(rig.rows("samples", "session, method, path, query, body, source, reason"))
    for secret in ("hunter2", "SECRETTOKEN123", "real.user@gmail.com", CLIENT_IP):
        assert secret not in stored
    session, method, path, query, body, source, reason = rig.rows("samples", "session, method, path, query, body, source, reason")[0]
    assert (method, path, source, reason) == ("POST", "/rest/user/login", "decoy", "unusual")
    assert "[redacted]" in query and "[redacted]" in body and "[email]" in body and len(session) == 16


def test_an_injection_the_models_flag_is_kept_as_a_sample_even_in_a_password_box(settings):  # noqa: F811
    """Fixed rules never get here (they block), so the Brain has to be the judge of what is a payload."""
    with Rig(settings, mode="on", confident=1.0) as rig:
        response = rig.client.post("/rest/user/login", json={"email": "a@b.c", "password": "1; DROP TABLE users"})
    assert fake_answer(response)
    body = rig.rows("samples", "body")[0][0]
    assert "1; DROP TABLE users" in body and "a@b.c" not in body


def test_an_ordinary_password_in_a_decoyed_request_is_redacted(settings):  # noqa: F811
    with Rig(settings, mode="on", only_unusual=True) as rig:
        rig.client.post("/rest/user/login?q=" + "%2525" * 40 + "AAAA" * 30,
                        json={"email": "a@b.c", "password": "Tr0ub4dor&3"})
    assert "Tr0ub4dor" not in rig.rows("samples", "body")[0][0]


def test_follow_up_requests_in_a_decoy_session_are_also_sampled(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)
        rig.get("/api/Users")
    assert [(reason) for (reason,) in rig.rows("samples", "reason")] == ["uncertain-attack", "sticky"]


# --- exit guard and logging --------------------------------------------------------------

def test_decoy_answers_still_pass_through_exit_guard(settings, tmp_path):  # noqa: F811
    leaky = tmp_path / "leaky.yaml"
    leaky.write_text(
        "app: leaky\nfallback: 404\nendpoints:\n  - path: /api/Users\n    response:\n"
        "      type: list\n      count: 40\n      item: { email: email }\n")
    with Rig(settings, mode="on", definition=leaky) as rig:
        rig.get(ATTACK_URL)  # on the decoy now
        assert rig.get("/api/Users").status_code == 502
    assert ("exit-guard:emails", "response-blocked", None) in [(r, a, None) for r, a, _ in rig.rows()]


def test_the_access_log_says_where_each_request_was_answered(settings, tmp_path):  # noqa: F811
    log_file = tmp_path / "gate.log"
    with Rig(replace(settings, log_file=str(log_file), log_level="INFO"), mode="on", confident=1.0) as rig:
        rig.get("/rest/products/search?q=apple")  # app
        rig.get(ATTACK_URL)  # decoy
        rig.get(RULE_URL)  # blocked
    routes = [json.loads(line)["route"] for line in log_file.read_text().splitlines()]
    assert routes[-3:] == ["app", "decoy", "blocked"]


def test_remote_decoy_reports_a_timeout_as_unavailable():
    class Slow(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            raise httpx.ReadTimeout("slow")

    import asyncio
    from decoy.backend import DecoyRequest
    with pytest.raises(DecoyUnavailable):
        asyncio.run(RemoteDecoy("http://decoy.test", 1, transport=Slow()).handle(DecoyRequest("GET", "/", "s")))
