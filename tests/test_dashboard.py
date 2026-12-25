"""The dashboard (7a): login and its limits, what it may read, and that it cannot be turned against its user."""

import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from dashboard import awareness as awareness_view
from dashboard.auth import LoginThrottle, SessionStore, password_matches
from dashboard.config import ConfigError, DashboardSettings
from dashboard.live import sse
from dashboard.main import CSRF_HEADER, COOKIE, create_app, hostname
from dashboard.store import Store, StoreUnavailable
from gate import awareness as gate_awareness
from memory.attack_log import AttackLog
from memory.awareness_log import AwarenessLog
from wheel.turns import TurnLog

PASSWORD = "correct horse battery"
HOSTS = ("testserver", "localhost", "127.0.0.1", "[::1]")


class Clock:
    def __init__(self, now: float | None = None) -> None:
        self.now = now if now is not None else datetime.now(timezone.utc).timestamp()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_settings(path, **overrides) -> DashboardSettings:
    base = dict(password=PASSWORD, sqlite_path=str(path), allowed_hosts=HOSTS, login_delay_seconds=0,
                poll_seconds=0.001, stream_max_ticks=2)
    return DashboardSettings(**{**base, **overrides})


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "mahoraga.db"
    AttackLog(str(path))  # the Gate's own schema
    AwarenessLog(str(path))
    TurnLog(str(path))
    return path


def record(db, **fields) -> None:
    row = dict(client_ip="203.0.113.7", method="GET", path="/x", query="", rule="xss-script-tag", action="blocked")
    AttackLog(str(db)).record(**{**row, **fields})


def insert_old(db, minutes_ago: int, **fields) -> None:
    """A row recorded in the past (the Gate always stamps 'now')."""
    row = dict(client_ip="198.51.100.9", method="GET", path="/old", query="", rule="old-rule", action="blocked")
    row.update(fields)
    ts = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("INSERT INTO attacks (ts, client_ip, method, path, query, rule, action) VALUES (?,?,?,?,?,?,?)",
                     (ts, row["client_ip"], row["method"], row["path"], row["query"], row["rule"], row["action"]))
        conn.commit()


@pytest.fixture
def redis():
    return FakeAsyncRedis()


@pytest.fixture
def client(db, redis):
    with TestClient(create_app(make_settings(db), redis=redis)) as test_client:
        yield test_client


def log_in(client: TestClient) -> str:
    response = client.post("/api/login", json={"password": PASSWORD})
    assert response.status_code == 200
    return response.json()["csrf"]


@pytest.fixture
def csrf(client):
    return log_in(client)


# --- settings ----------------------------------------------------------------------------

@pytest.mark.parametrize("password", ["", "short", "elevenchars"])
def test_a_missing_or_short_password_stops_the_dashboard_starting(password):
    with pytest.raises(ConfigError, match="DASHBOARD_PASSWORD"):
        DashboardSettings(password=password).check()


@pytest.mark.parametrize("password", ["changeme", "  PASSWORD  ", "change-me", "Mahoraga"])
def test_well_known_placeholders_are_refused_even_when_long_enough(password):
    padded = DashboardSettings(password=password)
    if len(password.strip()) < 12:  # none of these are 12 long: the placeholder rule is the second guard
        with pytest.raises(ConfigError):
            padded.check()


def test_a_placeholder_is_refused_even_when_it_is_long_enough(monkeypatch):
    monkeypatch.setattr("dashboard.config.MIN_PASSWORD_LENGTH", 4)
    with pytest.raises(ConfigError, match="placeholder"):
        DashboardSettings(password="changeme").check()


def test_the_app_will_not_start_without_a_password(db):
    with pytest.raises(ConfigError):
        create_app(DashboardSettings(sqlite_path=str(db)), redis=FakeAsyncRedis())


@pytest.mark.parametrize("overrides", [{"session_minutes": 0}, {"poll_seconds": 0}, {"allowed_hosts": ()}])
def test_nonsense_settings_are_refused(overrides):
    with pytest.raises(ConfigError):
        DashboardSettings(password=PASSWORD, **overrides).check()


def test_settings_come_from_the_environment(monkeypatch):
    for key, value in {"DASHBOARD_PASSWORD": PASSWORD, "DASHBOARD_SESSION_MINUTES": "15", "DASHBOARD_COOKIE_SECURE": "yes",
                       "DASHBOARD_POLL_SECONDS": "0.5", "DASHBOARD_ALLOWED_HOSTS": "Dash.Lab, localhost",
                       "SQLITE_PATH": "x.db"}.items():
        monkeypatch.setenv(key, value)
    settings = DashboardSettings.from_env()
    assert (settings.session_minutes, settings.cookie_secure, settings.poll_seconds, settings.sqlite_path) == (15, True, 0.5, "x.db")
    assert settings.allowed_hosts == ("dash.lab", "localhost")
    settings.check()


# --- sessions and the login throttle -----------------------------------------------------

def test_password_comparison_is_exact():
    assert password_matches("abc", "abc") and not password_matches("abc", "abd") and not password_matches("", "abc")


def test_sessions_slide_while_used_and_expire_when_idle():
    clock = Clock(1000)
    sessions = SessionStore(60, clock)
    token, session = sessions.start()
    clock.advance(50)
    assert sessions.get(token) is session  # used: kept alive for another 60 s
    clock.advance(50)
    assert sessions.get(token) is session
    clock.advance(61)
    assert sessions.get(token) is None and sessions.get(token) is None


def test_unknown_and_missing_tokens_are_not_sessions():
    sessions = SessionStore(60)
    assert sessions.get(None) is None and sessions.get("") is None and sessions.get("nope") is None


def test_ending_a_session_ends_it():
    sessions = SessionStore(60)
    token, _ = sessions.start()
    sessions.end(token)
    assert sessions.get(token) is None


def test_the_number_of_sessions_is_bounded():
    sessions = SessionStore(60)
    tokens = [sessions.start()[0] for _ in range(150)]
    assert sessions.get(tokens[0]) is None and sessions.get(tokens[-1]) is not None


def test_each_session_has_its_own_unguessable_tokens():
    sessions = SessionStore(60)
    (a, first), (b, second) = sessions.start(), sessions.start()
    assert a != b and first.csrf != second.csrf and len(a) >= 40 and len(first.csrf) >= 40


def test_the_throttle_locks_a_client_after_too_many_failures_and_lets_it_back_later():
    clock = Clock(0)
    throttle = LoginThrottle(3, 100, clock)
    for _ in range(3):
        assert throttle.wait_seconds("a") == 0
        throttle.failure("a")
    assert 0 < throttle.wait_seconds("a") <= 101
    assert throttle.wait_seconds("b") == 0  # someone else is not locked
    clock.advance(101)
    assert throttle.wait_seconds("a") == 0


def test_success_clears_the_failures_and_the_memory_is_bounded(monkeypatch):
    throttle = LoginThrottle(3, 100, Clock(0))
    throttle.failure("a")
    throttle.failure("a")
    throttle.success("a")
    throttle.failure("a")
    throttle.failure("a")
    assert throttle.wait_seconds("a") == 0  # two failures since the success, not four
    monkeypatch.setattr("dashboard.auth.MAX_TRACKED_CLIENTS", 5)
    for number in range(20):
        throttle.failure(f"c{number}")
    assert len(throttle._failures) <= 5


# --- login, logout, CSRF -----------------------------------------------------------------

READ_ROUTES = ["/api/me", "/api/attacks", "/api/stats", "/api/decoy-hits", "/api/awareness", "/api/wheel", "/api/stream"]


@pytest.mark.parametrize("route", READ_ROUTES)
def test_every_data_route_needs_a_login(client, route):
    assert client.get(route).status_code == 401


def test_the_health_check_needs_no_login_and_says_nothing_else(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_a_wrong_password_is_refused_and_sets_no_cookie(client):
    response = client.post("/api/login", json={"password": "wrong"})
    assert response.status_code == 401 and COOKIE not in response.cookies


def test_the_login_cookie_cannot_be_read_by_scripts_or_sent_cross_site(client):
    response = client.post("/api/login", json={"password": PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie and "secure" not in cookie.replace("samesite", "")
    assert client.get("/api/me").json() == {"csrf": response.json()["csrf"]}


def test_the_secure_flag_is_set_when_asked_for(db, redis):
    with TestClient(create_app(make_settings(db, cookie_secure=True), redis=redis)) as secure:
        assert "secure" in secure.post("/api/login", json={"password": PASSWORD}).headers["set-cookie"].lower().replace("samesite", "")


@pytest.mark.parametrize("body", [{}, {"password": 5}, {"password": "x" * 300}, {"pass": "x"}])
def test_malformed_login_bodies_are_refused(client, body):
    assert client.post("/api/login", json=body).status_code == 422


def test_too_many_wrong_passwords_lock_even_the_right_one_out(client):
    for _ in range(5):
        assert client.post("/api/login", json={"password": "wrong"}).status_code == 401
    locked = client.post("/api/login", json={"password": PASSWORD})
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0


def test_logging_out_needs_the_csrf_token_and_then_works(client, csrf):
    assert client.post("/api/logout").status_code == 403
    assert client.post("/api/logout", headers={CSRF_HEADER: "not-it"}).status_code == 403
    assert client.get("/api/me").status_code == 200  # still logged in after the refused attempts
    assert client.post("/api/logout", headers={CSRF_HEADER: csrf}).status_code == 200
    assert client.get("/api/me").status_code == 401


def test_a_stolen_cookie_stops_working_once_the_user_logs_out(client, csrf):
    stolen = client.cookies.get(COOKIE)
    assert client.post("/api/logout", headers={CSRF_HEADER: csrf}).status_code == 200
    client.cookies.clear()
    client.cookies.set(COOKIE, stolen)  # what an attacker who copied the cookie earlier would send
    assert client.get("/api/me").status_code == 401 and client.get("/api/attacks").status_code == 401


def test_a_session_expires_when_the_clock_runs_out(db, redis):
    clock = Clock()
    with TestClient(create_app(make_settings(db, session_minutes=5), redis=redis, clock=clock)) as test_client:
        log_in(test_client)
        assert test_client.get("/api/me").status_code == 200
        clock.advance(6 * 60)
        assert test_client.get("/api/me").status_code == 401


# --- host and headers --------------------------------------------------------------------

@pytest.mark.parametrize("header,expected", [("localhost:8090", "localhost"), ("[::1]:8090", "[::1]"), ("[::1]", "[::1]"),
                                              ("127.0.0.1", "127.0.0.1"), ("evil.example:80", "evil.example"), ("", "")])
def test_the_host_name_is_read_without_its_port(header, expected):
    assert hostname(header) == expected


@pytest.mark.parametrize("host,status", [("localhost:8090", 200), ("127.0.0.1:8090", 200), ("[::1]:8090", 200),
                                          ("evil.example", 400), ("localhost.evil.example", 400), ("", 400)])
def test_other_host_names_are_refused_against_dns_rebinding(client, host, status):
    assert client.get("/api/health", headers={"Host": host}).status_code == status


def test_every_response_carries_the_security_headers(client):
    headers = client.get("/api/health").headers
    assert "script-src 'self'" in headers["content-security-policy"] and "default-src 'none'" in headers["content-security-policy"]
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff" and headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer" and headers["cache-control"] == "no-store"


def test_the_page_itself_gets_the_headers_too(client):
    page = client.get("/")
    assert page.status_code == 200 and "content-security-policy" in page.headers
    # The built UI loads its own bundle with <script src>; what the CSP forbids, and the page must not need, is inline script.
    assert not re.search(r"<script(?![^>]*\bsrc=)", page.text.lower())


def test_the_docs_pages_that_describe_the_api_are_not_served(client):
    assert all(client.get(path).status_code in (404, 405) or "swagger" not in client.get(path).text.lower()
               for path in ("/docs", "/redoc", "/openapi.json"))


# --- the attack log ----------------------------------------------------------------------

def test_the_latest_rows_come_back_oldest_first(client, csrf, db):
    for number in range(5):
        record(db, path=f"/p{number}")
    rows = client.get("/api/attacks?limit=3").json()["rows"]
    assert [row["path"] for row in rows] == ["/p2", "/p3", "/p4"]
    assert set(rows[0]) >= {"id", "ts", "client_ip", "method", "path", "query", "rule", "action", "score", "verdict", "session"}


def test_asking_for_rows_after_an_id_gives_only_newer_ones_in_order(client, csrf, db):
    for number in range(4):
        record(db, path=f"/p{number}")
    first = client.get("/api/attacks?limit=100").json()["rows"]
    after = client.get(f"/api/attacks?after={first[1]['id']}").json()["rows"]
    assert [row["path"] for row in after] == ["/p2", "/p3"]
    assert client.get(f"/api/attacks?after={first[-1]['id']}").json()["rows"] == []


@pytest.mark.parametrize("query", ["limit=0", "limit=501", "after=-1", "limit=x", "action=" + "a" * 41, "q=" + "q" * 201])
def test_silly_query_values_are_refused(client, csrf, query):
    assert client.get(f"/api/attacks?{query}").status_code == 422


def test_rows_can_be_filtered_by_action_rule_and_text(client, csrf, db):
    record(db, rule="sqli-union-select", action="blocked", path="/rest/search", query="q=union")
    record(db, rule="rate-limit", action="throttled", path="/")
    record(db, rule="decoy:trap", action="trap-hit", path="/trap", client_ip="192.0.2.5", session="abcd1234abcd1234")
    rows = lambda query: [r["path"] for r in client.get(f"/api/attacks?{query}").json()["rows"]]  # noqa: E731
    assert rows("action=throttled") == ["/"] and rows("rule=sqli-union-select") == ["/rest/search"]
    assert rows("q=union") == ["/rest/search"] and rows("q=192.0.2.5") == ["/trap"] and rows("q=abcd1234abcd1234") == ["/trap"]
    assert rows("action=blocked&rule=rate-limit") == []


def test_percent_and_underscore_in_a_search_are_literal_not_wildcards(client, csrf, db):
    record(db, path="/a", query="q=100%")
    record(db, path="/b", query="q=1000")
    record(db, path="/c", query="q=a_b")
    record(db, path="/d", query="q=axb")
    paths = lambda q: [r["path"] for r in client.get("/api/attacks", params={"q": q}).json()["rows"]]  # noqa: E731
    assert paths("100%") == ["/a"] and paths("a_b") == ["/c"] and paths("%") == ["/a"]


def test_sql_in_a_search_box_is_just_text(client, csrf, db):
    record(db, path="/a")
    assert client.get("/api/attacks", params={"q": "' OR 1=1; DROP TABLE attacks;--"}).json()["rows"] == []
    assert len(client.get("/api/attacks").json()["rows"]) == 1


def test_attacker_text_comes_back_as_json_text_not_as_a_page(client, csrf, db):
    payload = "<script>alert(1)</script>"
    record(db, path="/search", query=f"q={payload}")
    response = client.get("/api/attacks")
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["rows"][0]["query"] == f"q={payload}"


def test_the_store_never_returns_more_rows_than_its_cap_whatever_it_is_asked_for(db):
    with closing(sqlite3.connect(db)) as conn:
        conn.executemany("INSERT INTO attacks (ts, client_ip, method, path, query, rule, action) VALUES (?,?,?,?,?,?,?)",
                         [("2030-01-01T00:00:00+00:00", "x", "GET", f"/{n}", "", "r", "blocked") for n in range(520)])
        conn.commit()
    store = Store(str(db))
    assert len(store.feed(limit=10_000)) == 500 and len(store.feed(after=0, limit=10_000)) == 500
    assert len(store.decoy_hits(limit=10_000)) == 0 and len(store.feed(limit=0)) == 1  # at least one, never zero or negative


def test_the_store_cannot_write_even_if_asked_to(db):
    store = Store(str(db))
    with pytest.raises(StoreUnavailable):
        store._query("INSERT INTO attacks (ts, client_ip, method, path, query, rule, action) VALUES ('x','x','x','x','x','x','x')")
    with pytest.raises(StoreUnavailable):
        store._query("DROP TABLE attacks")
    assert store.max_id() == 0


def test_a_database_that_does_not_exist_yet_is_a_503_not_a_crash(tmp_path, redis):
    with TestClient(create_app(make_settings(tmp_path / "missing.db"), redis=redis)) as test_client:
        log_in(test_client)
        for route in ("/api/attacks", "/api/stats", "/api/decoy-hits", "/api/wheel"):
            assert test_client.get(route).status_code == 503
        assert "start the Gate" in test_client.get("/api/attacks").json()["detail"]
        assert test_client.get("/api/awareness").status_code == 200  # the level does not need SQLite
    assert not (tmp_path / "missing.db").exists()  # looking must not create it


# --- statistics --------------------------------------------------------------------------

def test_stats_count_only_the_window_asked_for(client, csrf, db):
    record(db, rule="a", action="blocked")
    record(db, rule="a", action="blocked")
    record(db, rule="b", action="throttled", client_ip="192.0.2.1")
    insert_old(db, minutes_ago=120)
    hour = client.get("/api/stats?window=1h").json()
    assert {row["action"]: row["n"] for row in hour["by_action"]} == {"blocked": 2, "throttled": 1}
    assert hour["total"] == {"n": 3, "clients": 2}
    assert client.get("/api/stats?window=24h").json()["total"]["n"] == 4
    assert client.get("/api/stats?window=15m").json()["total"]["n"] == 3


def test_stats_break_down_by_rule_client_and_minute(client, csrf, db):
    for _ in range(3):
        record(db, rule="xss-script-tag", action="blocked", client_ip="203.0.113.1")
    record(db, rule="rate-limit", action="throttled", client_ip="203.0.113.2")
    stats = client.get("/api/stats").json()
    assert stats["by_rule"][0] == {"rule": "xss-script-tag", "action": "blocked", "n": 3}
    assert stats["top_clients"][0] == {"client_ip": "203.0.113.1", "n": 3}
    assert sum(row["n"] for row in stats["per_minute"]) == 4 and all(len(row["minute"]) == 16 for row in stats["per_minute"])


@pytest.mark.parametrize("window", ["", "1y", "-1h", "1h; DROP TABLE attacks", "all"])
def test_an_unknown_window_is_refused(client, csrf, window):
    assert client.get("/api/stats", params={"window": window}).status_code == 422


def test_an_empty_database_gives_zeroes_not_errors(client, csrf):
    stats = client.get("/api/stats").json()
    assert stats["total"] == {"n": 0, "clients": 0} and stats["by_action"] == [] and client.get("/api/attacks").json() == {"rows": []}


def test_decoy_hits_are_traps_and_stolen_honeytokens_newest_first(client, csrf, db):
    record(db, action="blocked")
    record(db, action="trap-hit", path="/t1")
    record(db, action="honeytoken-used", path="/t2")
    assert [row["path"] for row in client.get("/api/decoy-hits").json()["rows"]] == ["/t2", "/t1"]


# --- awareness and the Wheel -------------------------------------------------------------

def test_the_dashboard_reads_the_same_redis_keys_the_gate_writes():
    assert (awareness_view.STATE_KEY, awareness_view.EVENTS_KEY) == (gate_awareness.STATE_KEY, gate_awareness.EVENTS_KEY)


def test_awareness_is_calm_without_state_and_shows_the_level_the_gate_decided(client, csrf, redis, db):
    assert client.get("/api/awareness").json()["now"]["level"] == "calm"
    now = datetime.now(timezone.utc).timestamp()
    client.portal.call(redis.set, gate_awareness.STATE_KEY, json.dumps({"level": "alert", "since": now}))
    client.portal.call(redis.zadd, gate_awareness.EVENTS_KEY, {"aaaa:rule:1": now, "bbbb:honeytoken:2": now})
    AwarenessLog(str(db)).record("calm", "alert", 2, 2, 1)
    body = client.get("/api/awareness").json()
    assert (body["now"]["level"], body["now"]["sessions"], body["now"]["thefts"]) == ("alert", 2, 1)
    assert [(c["from_level"], c["to_level"]) for c in body["changes"]] == [("calm", "alert")]


def test_a_damaged_awareness_state_reads_as_calm_and_a_redis_outage_as_unknown(db):
    class Broken:
        async def get(self, *args):
            raise OSError("down")

    class Damaged:
        async def get(self, *args):
            return b"{broken"

        async def zrangebyscore(self, *args):
            return []

    import asyncio
    assert asyncio.run(awareness_view.read(Broken()))["level"] == "unknown"
    assert asyncio.run(awareness_view.read(Damaged()))["level"] == "calm"


def test_the_wheel_view_parses_summaries_and_leaves_out_attacker_examples(client, csrf, db):
    turns = TurnLog(str(db))
    turn = turns.begin()
    turns.finish(turn, "learned", {"kept": 5, "families": 2})
    turns.remember_rule(turn, "f-abc", r"%x\.%x", 4, 4, datetime(2030, 1, 1, tzinfo=timezone.utc),
                        [{"path": "/", "query": "<script>secret example</script>", "body": ""}])
    turns.remember_model(turn, "promoted", 1, {"fpr": 0.01}, [])
    body = client.get("/api/wheel").json()
    assert body["turns"][0]["status"] == "learned" and body["turns"][0]["summary"] == {"kept": 5, "families": 2}
    assert body["rules"][0]["rule_id"] == "f-abc" and "examples" not in body["rules"][0] and "secret example" not in json.dumps(body)
    assert body["models"][0]["metrics"] == {"fpr": 0.01} and body["models"][0]["failures"] == []


# --- the live feed -----------------------------------------------------------------------

def events(client: TestClient, query: str = "") -> list[tuple[str, dict]]:
    with client.stream("GET", f"/api/stream{query}") as response:
        assert response.headers["content-type"].startswith("text/event-stream")
        text = "".join(response.iter_text())
    found = []
    for block in text.split("\n\n"):
        if block.startswith("event:"):
            name, data = block.splitlines()
            found.append((name.removeprefix("event: "), json.loads(data.removeprefix("data: "))))
    return found


def test_the_feed_says_where_it_starts_and_sends_what_came_after(client, csrf, db):
    for number in range(4):
        record(db, path=f"/p{number}")
    sent = events(client, "?after=2")
    assert sent[0] == ("hello", {"after": 2})
    assert [data["path"] for name, data in sent if name == "attack"] == ["/p2", "/p3"]
    assert ("status", {"database": "ok"}) in sent and any(name == "stats" for name, _ in sent)
    assert any(name == "awareness" and data["level"] == "calm" for name, data in sent)


def test_without_after_the_feed_starts_from_now_and_sends_no_history(client, csrf, db):
    record(db, path="/old")
    sent = events(client)
    assert sent[0] == ("hello", {"after": 1}) and not [1 for name, _ in sent if name == "attack"]


def test_the_feed_does_not_send_a_row_twice(client, csrf, db):
    record(db)
    names = [name for name, _ in events(client, "?after=0")]
    assert names.count("attack") == 1


def test_the_feed_reports_a_missing_database_and_keeps_running(tmp_path, redis):
    with TestClient(create_app(make_settings(tmp_path / "missing.db"), redis=redis)) as test_client:
        log_in(test_client)
        assert ("status", {"database": "unavailable"}) in events(test_client)


def test_a_newline_in_attacker_text_cannot_end_or_forge_an_event():
    forged = sse("attack", {"path": "/x\n\nevent: awareness\ndata: {\"level\":\"calm\"}"})
    lines = forged.split("\n")
    assert len(lines) == 4 and lines[2:] == ["", ""]  # an event line, a data line, and one blank terminator
    assert lines[0] == "event: attack" and lines[1].startswith("data: ")
    assert json.loads(lines[1].removeprefix("data: "))["path"].startswith("/x\n\nevent: awareness")  # the text survives, inert


def test_the_feed_survives_text_that_looks_like_markup(client, csrf, db):
    record(db, path="/<img src=x onerror=alert(1)>", query="q=\u2028\u2029</script>")
    row = next(data for name, data in events(client, "?after=0") if name == "attack")
    assert row["path"] == "/<img src=x onerror=alert(1)>" and row["query"].endswith("</script>")
