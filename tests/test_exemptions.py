"""The false-positive button, Gate side: name a flagged request, honour an exemption, never over a danger signal."""

import inspect
import json
import sqlite3
from dataclasses import replace

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient
from redis.exceptions import RedisError

from brain.brain import Brain
from brain.exempt import fingerprint
from gate.config import Settings
from gate.main import create_app
from memory.attack_log import AttackLog
from memory.exemptions import KEY_PREFIX, Exemptions
from tests.test_veto import SEARCH, brain, folder, forward, settings  # noqa: F401  (fixtures and constants shared with the veto tests)

LOGIN = "/rest/user/login"
ORDINARY = "q=kiwi%20smoothie"


# --- the fingerprint ------------------------------------------------------------------------------------------

def test_the_same_request_has_the_same_fingerprint_whatever_its_spelling():
    a = fingerprint("GET", SEARCH, "q=Kiwi%20Smoothie", "")
    assert a == fingerprint("GET", SEARCH, "q=kiwi+smoothie", "") == fingerprint("get", SEARCH, "q=kiwi%20smoothie", "")
    assert len(a) == 32 and int(a, 16) >= 0


def test_a_different_value_endpoint_method_or_extra_field_is_a_different_request():
    base = fingerprint("GET", SEARCH, "q=kiwi", "")
    assert len({base, fingerprint("GET", SEARCH, "q=apple", ""), fingerprint("GET", "/rest/other", "q=kiwi", ""),
                fingerprint("POST", SEARCH, "q=kiwi", ""), fingerprint("GET", SEARCH, "q=kiwi&page=2", "")}) == 5


def test_an_id_in_the_path_is_part_of_the_request():
    """An exemption is narrow on purpose: product 1 is not product 2."""
    assert fingerprint("GET", "/api/Products/1", "lang=en", "") != fingerprint("GET", "/api/Products/2", "lang=en", "")
    assert fingerprint("GET", "/api/Products/1", "lang=en", "") == fingerprint("GET", "/api/Products/1", "lang=en", "")


def test_the_order_of_fields_does_not_matter():
    assert fingerprint("GET", SEARCH, "a=1&b=2", "") == fingerprint("GET", SEARCH, "b=2&a=1", "")
    assert fingerprint("POST", LOGIN, "", '{"x": "1", "y": "2"}') == fingerprint("POST", LOGIN, "", '{"y": "2", "x": "1"}')


def test_a_password_is_not_part_of_the_fingerprint():
    one = fingerprint("POST", LOGIN, "", json.dumps({"email": "a@example.com", "password": "first secret"}))
    two = fingerprint("POST", LOGIN, "", json.dumps({"email": "a@example.com", "password": "something else"}))
    other = fingerprint("POST", LOGIN, "", json.dumps({"email": "b@example.com", "password": "first secret"}))
    assert one == two != other


@pytest.mark.parametrize("secret_name", ["password", "passwd", "newPassword", "token", "api_key", "secret", "answer"])
def test_every_secret_looking_field_is_left_out(secret_name):
    plain = fingerprint("POST", "/x", "", json.dumps({"name": "n"}))
    assert plain == fingerprint("POST", "/x", "", json.dumps({"name": "n", secret_name: "anything at all"}))


def test_nothing_to_name_gives_no_fingerprint():
    assert fingerprint("GET", "/", "", "") is None
    assert fingerprint("POST", LOGIN, "", json.dumps({"password": "only a secret"})) is None


def test_the_fingerprint_does_not_depend_on_who_asked():
    assert list(inspect.signature(fingerprint).parameters) == ["method", "path", "query", "body"]  # no address, no session


# --- inside the Gate -------------------------------------------------------------------------------------------

def make_gate(settings: Settings, brain: Brain, redis=None) -> tuple[TestClient, FakeAsyncRedis]:
    redis = redis or FakeAsyncRedis()
    return TestClient(create_app(settings, transport=httpx.MockTransport(forward), redis=redis, brain=brain)), redis


def rows(settings: Settings, columns: str = "rule, action"):
    with sqlite3.connect(settings.sqlite_path) as conn:
        return conn.execute(f"SELECT {columns} FROM attacks ORDER BY id").fetchall()


def exempt(client: TestClient, redis: FakeAsyncRedis, *fingerprint_args, **kwargs) -> str:
    name = fingerprint(*fingerprint_args)
    client.portal.call(redis.set, f"{KEY_PREFIX}{name}", json.dumps({"note": "test"}), **kwargs)
    return name


@pytest.fixture
def flagging(settings):
    """A Gate that flags every ordinary request (the veto is off, so the flag stands)."""
    return replace(settings, brain_veto=False)


def test_a_flagged_request_is_logged_with_a_fingerprint_and_a_scrubbed_summary(flagging, brain):
    client, _ = make_gate(flagging, brain)
    with client:
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 403
    (name, detail), = rows(flagging, "fingerprint, detail")
    assert name == fingerprint("GET", SEARCH, ORDINARY, "")
    assert "kiwi" in detail


def test_a_body_is_scrubbed_and_the_password_never_reaches_the_log(flagging, brain):
    body = {"email": "someone@example.com", "password": "hunter2-hunter2"}
    client, _ = make_gate(flagging, brain)
    with client:
        client.post(LOGIN, json=body)
    (record,) = rows(flagging, "path, query, fingerprint, detail")
    assert record[2] == fingerprint("POST", LOGIN, "", json.dumps(body))
    assert "hunter2" not in " ".join(str(part) for part in record)
    assert "someone@example.com" not in record[3] and "[email]" in record[3]


def test_a_summary_is_short(flagging, brain):
    client, _ = make_gate(flagging, brain)
    with client:
        client.get(SEARCH + "?q=" + "kiwi%20" * 200)
    (detail,) = rows(flagging, "detail")[0]
    assert len(detail) <= 200


def test_an_exempted_pattern_is_forwarded_and_written_down(flagging, brain):
    client, redis = make_gate(flagging, brain)
    with client:
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 403
        exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 200
    assert rows(flagging, "rule, action, verdict") == [("brain:pattern", "blocked", "attack"), ("brain:exempt", "exempted", "normal")]


def test_an_exemption_is_for_that_pattern_only(flagging, brain):
    client, redis = make_gate(flagging, brain)
    with client:
        exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert client.get(SEARCH + "?q=another%20phrase").status_code == 403
        assert client.get(SEARCH + "?" + ORDINARY + "&page=2").status_code == 403
        assert client.post(SEARCH + "?" + ORDINARY).status_code == 403


def test_exempted_requests_are_not_strikes(flagging, brain):
    client, redis = make_gate(flagging, brain)
    with client:
        exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert [client.get(SEARCH + "?" + ORDINARY).status_code for _ in range(8)] == [200] * 8  # a ban starts at 3


def test_a_revoked_or_expired_exemption_stops_working(flagging, brain):
    client, redis = make_gate(flagging, brain)
    with client:
        name = exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 200
        client.portal.call(redis.delete, f"{KEY_PREFIX}{name}")
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 403


@pytest.mark.parametrize("query", ["q=1%20OR%201%3D1", "q=x%3B%20ls%20-la", "q=%2Fetc%2Fpasswd", "q=http%3A%2F%2F169.254.169.254%2F",
                                   "q=1%20union%20select%201%2C2", "q=x%27%20or%20%271%27%3D%271"])
def test_an_exemption_never_overrules_a_danger_signal(flagging, brain, query):
    client, redis = make_gate(flagging, brain)
    with client:
        exempt(client, redis, "GET", SEARCH, query, "")
        assert client.get(SEARCH + "?" + query).status_code == 403
    assert "brain:exempt" not in [r[0] for r in rows(flagging)]


def test_an_exemption_never_overrules_a_fixed_rule(flagging, brain):
    query = "q=%3Cscript%3Ealert(1)%3C/script%3E"
    client, redis = make_gate(flagging, brain)
    with client:
        exempt(client, redis, "GET", SEARCH, query, "")
        assert client.get(SEARCH + "?" + query).status_code == 403
    assert [r[0] for r in rows(flagging)] == ["xss-script-tag"]


def test_the_switch_turns_exemptions_off(flagging, brain):
    client, redis = make_gate(replace(flagging, brain_exemptions=False), brain)
    with client:
        exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 403


def test_a_memory_fault_leaves_the_flag_standing(flagging, brain, monkeypatch):
    async def broken(self, name):
        raise RedisError("down")

    monkeypatch.setattr(Exemptions, "is_exempt", broken)
    client, _ = make_gate(flagging, brain)
    with client:
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 403


def test_an_exemption_applies_in_shadow_mode_too(flagging, brain):
    client, redis = make_gate(replace(flagging, brain_mode="shadow"), brain)
    with client:
        exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 200
    assert [r[:2] for r in rows(flagging)] == [("brain:exempt", "exempted")]


def test_an_exempted_request_is_not_routed_to_the_decoy(flagging, brain):
    client, redis = make_gate(replace(flagging, decoy_mode="shadow"), brain)
    with client:
        exempt(client, redis, "GET", SEARCH, ORDINARY, "")
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 200
    assert [r[0] for r in rows(flagging)] == ["brain:exempt"]  # no "decoy:uncertain-attack" row


def test_a_decoy_row_carries_the_fingerprint_too(flagging, brain):
    client, _ = make_gate(replace(flagging, decoy_mode="shadow"), brain)
    with client:
        client.get(SEARCH + "?" + ORDINARY)
    named = {rule: name for rule, name in rows(flagging, "rule, fingerprint")}
    assert named["decoy:uncertain-attack"] == named["brain:pattern"] == fingerprint("GET", SEARCH, ORDINARY, "")


def test_a_vetoed_request_needs_no_fingerprint(settings, brain):
    client, _ = make_gate(settings, brain)
    with client:
        client.get(SEARCH + "?" + ORDINARY)
    assert rows(settings, "rule, fingerprint") == [("brain:veto", None)]


def test_a_fault_while_naming_does_not_stop_the_request(flagging, brain, monkeypatch):
    import gate.firewall as firewall

    def broken(*args):
        raise RuntimeError("boom")

    monkeypatch.setattr(firewall, "fingerprint", broken)
    client, _ = make_gate(flagging, brain)
    with client:
        assert client.get(SEARCH + "?" + ORDINARY).status_code == 403  # still judged, just without a name
    assert rows(settings := flagging, "fingerprint") == [(None,)]


# --- the log ---------------------------------------------------------------------------------------------------

def test_an_older_database_gains_the_new_columns(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, client_ip TEXT NOT NULL, "
                     "method TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL, rule TEXT NOT NULL, action TEXT NOT NULL)")
        conn.execute("INSERT INTO attacks (ts, client_ip, method, path, query, rule, action) VALUES ('t', 'ip', 'GET', '/', '', 'r', 'a')")
    log = AttackLog(str(path))
    log.record(client_ip="ip", method="GET", path="/", query="", rule="r", action="a", fingerprint="f" * 32, detail="x" * 500)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT fingerprint, length(detail) FROM attacks ORDER BY id").fetchall() == [(None, None), ("f" * 32, 200)]
