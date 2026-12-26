"""The false-positive button, dashboard side: mark a flagged request as normal, list the exemptions, revoke one."""

import asyncio
import json
import re
import sqlite3
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest
from fakeredis import FakeAsyncRedis, FakeServer
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

from dashboard import exemptions as board_module
from dashboard.config import ConfigError, DashboardSettings
from dashboard.exemptions import KEY_PREFIX, ExemptionBoard, clean_note
from dashboard.main import CSRF_HEADER, create_app
from dashboard.store import Store
from memory.exemptions import KEY_PREFIX as GATE_KEY_PREFIX, Exemptions
from tests.test_dashboard import PASSWORD, csrf, client, db, log_in, make_settings, record, redis  # noqa: F401  (fixtures and helpers)
from tests.test_exemptions import ORDINARY, SEARCH, make_gate
from tests.test_veto import brain, folder, settings  # noqa: F401  (fixtures for the end-to-end test)

A, B = "a" * 32, "b" * 32
DAY = 86_400


def headers(csrf: str) -> dict:
    return {CSRF_HEADER: csrf}


def flag(db, fingerprint: str | None = A, **fields) -> None:
    record(db, rule="brain:pattern", action="blocked", fingerprint=fingerprint, detail="q=kiwi", **fields)


def ttl(client: TestClient, redis, fingerprint: str = A) -> int:
    return client.portal.call(redis.ttl, f"{KEY_PREFIX}{fingerprint}")


def put(client: TestClient, redis, key: str, value: str, seconds: int = 100) -> None:
    client.portal.call(partial(redis.set, key, value, ex=seconds))


def stored(client: TestClient, redis, fingerprint: str = A) -> dict:
    return json.loads(client.portal.call(redis.get, f"{KEY_PREFIX}{fingerprint}"))


# --- the two copies of the key format ----------------------------------------------------------------------

def test_the_dashboard_and_the_gate_use_the_same_key():
    assert KEY_PREFIX == GATE_KEY_PREFIX


def test_the_dashboard_module_does_not_need_the_gates_code():
    """The dashboard image holds only dashboard/, decoy/ and exit_guard/."""
    source = Path(board_module.__file__).read_text()
    assert not re.search(r"^\s*(from|import)\s+(gate|memory|brain|wheel)\b", source, re.M)


# --- who may use it -----------------------------------------------------------------------------------------

def test_everything_needs_a_login(client, db):
    flag(db)
    assert client.get("/api/exemptions").status_code == 401
    assert client.post("/api/exemptions", json={"attack_id": 1}).status_code == 401
    assert client.delete(f"/api/exemptions/{A}").status_code == 401


def test_a_change_needs_the_csrf_token(client, csrf, db):
    flag(db)
    assert client.post("/api/exemptions", json={"attack_id": 1}).status_code == 403
    assert client.post("/api/exemptions", json={"attack_id": 1}, headers={CSRF_HEADER: "wrong"}).status_code == 403
    assert client.delete(f"/api/exemptions/{A}").status_code == 403
    assert client.get("/api/exemptions").json()["exemptions"] == []  # nothing happened


# --- what the feed offers -----------------------------------------------------------------------------------

def test_a_flagged_row_is_offered_with_its_summary_but_not_its_fingerprint(client, csrf, db):
    flag(db)
    record(db)  # an ordinary fixed-rule block: nothing to exempt
    first, second = client.get("/api/attacks").json()["rows"]
    assert (first["exemptable"], first["detail"]) == (1, "q=kiwi")
    assert (second["exemptable"], second["detail"]) == (0, None)
    assert all("fingerprint" not in row for row in (first, second))
    assert all("fingerprint" not in row for row in client.get("/api/decoy-hits").json()["rows"])


def test_an_old_database_still_shows_its_rows(tmp_path, redis):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        # an older Gate's table: everything the feed already reads, but no fingerprint or detail yet
        conn.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, client_ip TEXT NOT NULL, "
                     "method TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL, rule TEXT NOT NULL, action TEXT NOT NULL, "
                     "score REAL, verdict TEXT, anomaly REAL, session TEXT)")
        conn.execute("INSERT INTO attacks (ts, client_ip, method, path, query, rule, action) VALUES ('t', 'ip', 'GET', '/', '', 'r', 'a')")
    with TestClient(create_app(make_settings(path), redis=redis)) as old:
        token = log_in(old)
        (row,) = old.get("/api/attacks").json()["rows"]
        assert (row["detail"], row["exemptable"]) == (None, 0)
        assert old.post("/api/exemptions", json={"attack_id": 1}, headers=headers(token)).status_code == 404


# --- granting -----------------------------------------------------------------------------------------------

def test_marking_a_row_as_normal_lasts_a_week_by_default(client, csrf, db, redis):
    flag(db)
    response = client.post("/api/exemptions", json={"attack_id": 1, "note": "my own search"}, headers=headers(csrf))
    assert response.status_code == 200
    assert response.json()["fingerprint"] == A and response.json()["days"] == 7
    assert abs(ttl(client, redis) - 7 * DAY) <= 5
    entry = stored(client, redis)
    assert (entry["note"], entry["method"], entry["path"], entry["rule"], entry["detail"]) == ("my own search", "GET", "/x", "brain:pattern", "q=kiwi")
    assert entry["expires"] - entry["created"] == 7 * DAY


@pytest.mark.parametrize("days", [1, 30])
def test_the_operator_can_pick_a_length_within_the_limits(client, csrf, db, redis, days):
    flag(db)
    assert client.post("/api/exemptions", json={"attack_id": 1, "days": days}, headers=headers(csrf)).status_code == 200
    assert abs(ttl(client, redis) - days * DAY) <= 5


@pytest.mark.parametrize("days", [0, -1, 31, 3650])
def test_a_length_outside_the_limits_is_refused(client, csrf, db, redis, days):
    flag(db)
    assert client.post("/api/exemptions", json={"attack_id": 1, "days": days}, headers=headers(csrf)).status_code == 422
    assert client.get("/api/exemptions").json()["exemptions"] == []


def test_only_a_row_the_brain_flagged_can_be_exempted(client, csrf, db):
    record(db)  # a fixed rule: no fingerprint
    assert client.post("/api/exemptions", json={"attack_id": 1}, headers=headers(csrf)).status_code == 422
    assert client.post("/api/exemptions", json={"attack_id": 99}, headers=headers(csrf)).status_code == 404
    assert client.get("/api/exemptions").json()["exemptions"] == []


@pytest.mark.parametrize("bad", ["../../etc", "a" * 31 + "*", "A" * 32, "a" * 31, "a" * 33, "exempt:" + "a" * 25])
def test_a_damaged_fingerprint_in_the_log_is_never_used_as_a_key(client, csrf, db, redis, bad):
    flag(db, fingerprint=bad)
    assert client.post("/api/exemptions", json={"attack_id": 1}, headers=headers(csrf)).status_code == 422
    assert client.portal.call(redis.keys, "*") == []


def test_the_browser_cannot_name_a_pattern_of_its_own(client, csrf, db, redis):
    flag(db)
    client.post("/api/exemptions", json={"attack_id": 1, "fingerprint": B}, headers=headers(csrf))
    assert client.portal.call(redis.exists, f"{KEY_PREFIX}{A}") == 1 and client.portal.call(redis.exists, f"{KEY_PREFIX}{B}") == 0


def test_a_note_is_one_short_clean_line(client, csrf, db, redis):
    flag(db)
    client.post("/api/exemptions", json={"attack_id": 1, "note": "line one\nline two\x00\x1b[31mred"}, headers=headers(csrf))
    assert stored(client, redis)["note"] == "line one line two [31mred"
    assert clean_note("  spaced   out  ") == "spaced out"
    too_long = client.post("/api/exemptions", json={"attack_id": 1, "note": "x" * 201}, headers=headers(csrf))
    assert too_long.status_code == 422


def test_granting_again_renews_the_time(client, csrf, db, redis):
    flag(db)
    client.post("/api/exemptions", json={"attack_id": 1, "days": 1}, headers=headers(csrf))
    client.post("/api/exemptions", json={"attack_id": 1, "days": 10}, headers=headers(csrf))
    assert abs(ttl(client, redis) - 10 * DAY) <= 5
    assert len(client.get("/api/exemptions").json()["exemptions"]) == 1


def test_there_is_a_ceiling_on_how_many_exist(client, csrf, db, redis, monkeypatch):
    monkeypatch.setattr(board_module, "MAX_EXEMPTIONS", 2)
    for name in ("1" * 32, "2" * 32, "3" * 32):
        flag(db, fingerprint=name)
    assert [client.post("/api/exemptions", json={"attack_id": n}, headers=headers(csrf)).status_code for n in (1, 2, 3)] == [200, 200, 409]
    assert client.post("/api/exemptions", json={"attack_id": 1}, headers=headers(csrf)).status_code == 200  # renewing one that exists is fine


# --- listing and revoking -------------------------------------------------------------------------------------

def test_the_list_shows_what_is_left_soonest_first(client, csrf, db):
    flag(db, fingerprint=A)
    flag(db, fingerprint=B)
    client.post("/api/exemptions", json={"attack_id": 1, "days": 5}, headers=headers(csrf))
    client.post("/api/exemptions", json={"attack_id": 2, "days": 1, "note": "soon"}, headers=headers(csrf))
    body = client.get("/api/exemptions").json()
    assert [e["fingerprint"] for e in body["exemptions"]] == [B, A]
    assert abs(body["exemptions"][0]["seconds_left"] - DAY) <= 5 and body["exemptions"][0]["note"] == "soon"
    assert (body["default_days"], body["max_days"]) == (7, 30)


def test_a_damaged_value_is_still_listed_so_it_can_be_revoked(client, csrf, redis):
    put(client, redis, f"{KEY_PREFIX}{A}", "not json")
    put(client, redis, f"{KEY_PREFIX}{B}", "[1, 2]")
    listed = client.get("/api/exemptions").json()["exemptions"]
    assert sorted((e["fingerprint"], e.get("damaged")) for e in listed) == [(A, True), (B, True)]
    assert client.delete(f"/api/exemptions/{A}", headers=headers(csrf)).status_code == 200


def test_a_key_that_expires_while_the_list_is_built_is_left_out():
    """The scan sees the key, then Redis drops it before it is read: it must not appear as a ghost entry."""
    class Racing:
        async def scan_iter(self, **_):
            yield f"{KEY_PREFIX}{A}".encode()

        async def get(self, _):
            return None

        async def ttl(self, _):
            return -2

    assert asyncio.run(ExemptionBoard(Racing()).listing()) == []


def test_revoking_removes_only_that_exemption(client, csrf, db, redis):
    flag(db, fingerprint=A)
    flag(db, fingerprint=B)
    for n in (1, 2):
        client.post("/api/exemptions", json={"attack_id": n}, headers=headers(csrf))
    put(client, redis, "rate:203.0.113.7", "3")
    assert client.delete(f"/api/exemptions/{A}", headers=headers(csrf)).json() == {"revoked": True}
    assert [e["fingerprint"] for e in client.get("/api/exemptions").json()["exemptions"]] == [B]
    assert client.portal.call(redis.get, "rate:203.0.113.7") == b"3"  # nothing outside the prefix is touched
    assert client.delete(f"/api/exemptions/{A}", headers=headers(csrf)).status_code == 404  # already gone


@pytest.mark.parametrize("bad", ["g" * 32, "a" * 31, "A" * 32, "*", "a" * 31 + "*", "%2e%2e"])
def test_revoking_takes_only_a_real_fingerprint(client, csrf, redis, bad):
    put(client, redis, f"{KEY_PREFIX}{A}", "{}")
    assert client.delete(f"/api/exemptions/{bad}", headers=headers(csrf)).status_code in (404, 422)
    assert client.portal.call(redis.exists, f"{KEY_PREFIX}{A}") == 1  # a wildcard removed nothing


# --- when something is down -----------------------------------------------------------------------------------

class Down:
    """A Redis that cannot be reached."""

    def __getattr__(self, name):
        if name == "scan_iter":
            async def scan(**_):
                raise RedisConnectionError("down")
                yield  # pragma: no cover  (makes this an async generator)
            return scan

        async def fail(*_, **__):
            raise RedisConnectionError("down")
        return fail


def test_a_redis_outage_is_a_clear_503(db):
    flag(db)
    with TestClient(create_app(make_settings(db), redis=Down())) as client:
        token = log_in(client)
        assert client.get("/api/exemptions").status_code == 503
        assert client.post("/api/exemptions", json={"attack_id": 1}, headers=headers(token)).status_code == 503
        assert client.delete(f"/api/exemptions/{A}", headers=headers(token)).status_code == 503


def test_a_missing_database_is_a_clear_503(tmp_path, redis):
    with TestClient(create_app(make_settings(tmp_path / "missing.db"), redis=redis)) as client:
        token = log_in(client)
        assert client.post("/api/exemptions", json={"attack_id": 1}, headers=headers(token)).status_code == 503


@pytest.mark.parametrize("days, limit", [(0, 30), (31, 30), (40, 30)])
def test_the_lengths_must_make_sense(tmp_path, days, limit):
    with pytest.raises(ConfigError):
        DashboardSettings(password=PASSWORD, exemption_default_days=days, exemption_max_days=limit).check()


def test_the_store_reads_a_row_only_from_a_database_that_has_fingerprints(db):
    flag(db)
    assert Store(str(db)).exemptable_row(1)["fingerprint"] == A
    assert Store(str(db)).exemptable_row(5) is None


# --- the whole loop ---------------------------------------------------------------------------------------------

def test_flag_it_in_the_gate_mark_it_normal_in_the_dashboard_and_the_gate_lets_it_through(settings, brain):
    """The Gate flags a harmless search; the operator marks the row; the same search then passes the Gate."""
    server = FakeServer()
    gate_settings = replace(settings, brain_veto=False)  # the veto is off, so the flag stands
    gate, _ = make_gate(gate_settings, brain, redis=FakeAsyncRedis(server=server))
    with gate:
        assert gate.get(SEARCH + "?" + ORDINARY).status_code == 403
        with TestClient(create_app(make_settings(gate_settings.sqlite_path), redis=FakeAsyncRedis(server=server))) as dash:
            token = log_in(dash)
            (row,) = [r for r in dash.get("/api/attacks").json()["rows"] if r["exemptable"]]
            assert row["detail"] and "kiwi" in row["detail"]
            granted = dash.post("/api/exemptions", json={"attack_id": row["id"], "note": "my own smoothie search"},
                                headers=headers(token))
            assert granted.status_code == 200
            assert gate.portal.call(Exemptions(FakeAsyncRedis(server=server)).is_exempt, granted.json()["fingerprint"])
            assert gate.get(SEARCH + "?" + ORDINARY).status_code == 200  # let through
            assert gate.get(SEARCH + "?q=apple%20smoothie").status_code == 403  # another pattern is still flagged
            assert dash.delete(f"/api/exemptions/{granted.json()['fingerprint']}", headers=headers(token)).status_code == 200
            assert gate.get(SEARCH + "?" + ORDINARY).status_code == 403  # revoked: flagged again
