"""The Gate watches every request for trap paths and honeytokens, whether or not the decoy runs."""

import logging
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from decoy import traps
from decoy.backend import DecoyRequest
from decoy.faker_backend import FakerDecoy
from decoy.honeytoken import HoneytokenTracker
from decoy.install import load_or_create_key
from decoy.watch import DecoyWatch
from gate.config import Settings
from gate.main import create_app, load_watch
from tests.test_decoy import foreign_jwt

SHIPPED = Path(__file__).parent.parent / "decoy" / "definitions" / "juice-shop.yaml"
KEY = b"k" * 32
TRAP = "/rest/admin/export-deadbeef"


def ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="app")


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        upstream_url="http://upstream.test", upstream_timeout=5, log_level="WARNING", log_file=None,
        sqlite_path=str(tmp_path / "attacks.db"), model_dir=str(tmp_path / "no-models"),
        ban_after_blocks=3, rate_limit_requests=1000,
    )


def client_for(settings: Settings, watch: DecoyWatch | None) -> TestClient:
    return TestClient(create_app(settings, transport=httpx.MockTransport(ok), redis=FakeAsyncRedis(), watch=watch))


def watch() -> DecoyWatch:
    return DecoyWatch([TRAP], HoneytokenTracker(KEY))


def rows(settings: Settings) -> list[tuple]:
    with sqlite3.connect(settings.sqlite_path) as conn:
        return conn.execute("SELECT path, rule, action, verdict FROM attacks ORDER BY id").fetchall()


def issued_token(session: str = "10.0.0.9") -> str:
    decoy = FakerDecoy.load(SHIPPED, KEY)
    import json
    return json.loads(decoy.handle(DecoyRequest("POST", "/rest/user/login", session)).body)["authentication"]["token"]


# --- traps -------------------------------------------------------------------------------

def test_a_request_for_a_trap_path_is_logged_as_an_attacker_but_still_forwarded(settings):
    with client_for(settings, watch()) as client:
        assert client.get(TRAP).status_code == 200  # the real app decides what to answer
    assert rows(settings) == [(TRAP, "decoy:trap", "trap-hit", "attacker-confirmed")]


def test_trap_hits_count_as_strikes_and_lead_to_a_ban(settings):
    with client_for(settings, watch()) as client:
        for _ in range(3):
            client.get(TRAP)
        assert client.get("/").status_code == 403  # banned after three strikes


def test_ordinary_paths_are_not_traps(settings):
    with client_for(settings, watch()) as client:
        for path in ("/", "/rest/admin", "/rest/admin/export", TRAP + "x"):
            client.get(path)
    assert rows(settings) == []


# --- honeytokens -------------------------------------------------------------------------

@pytest.mark.parametrize("how", ["bearer", "cookie", "query", "body"])
def test_a_honeytoken_in_any_part_of_the_request_is_confirmed_theft(settings, how):
    token = issued_token()
    with client_for(settings, watch()) as client:
        if how == "bearer":
            client.get("/rest/user/whoami", headers={"Authorization": f"Bearer {token}"})
        elif how == "cookie":
            client.get("/rest/user/whoami", headers={"Cookie": f"token={token}"})
        elif how == "query":
            client.get("/rest/user/whoami", params={"access_token": token})
        else:
            client.post("/rest/basket", json={"auth": token})
    assert [row[1:] for row in rows(settings)] == [("decoy:honeytoken", "honeytoken-used", "theft-confirmed")]


def test_the_token_itself_is_never_written_to_the_log_or_the_database(settings, tmp_path):
    token = issued_token()
    log_file = tmp_path / "gate.log"
    with client_for(replace(settings, log_file=str(log_file), log_level="INFO"), watch()) as client:
        client.get("/rest/user/whoami", headers={"Authorization": f"Bearer {token}"}, params={"x": "1"})
    assert token not in log_file.read_text() and token not in repr(rows(settings))
    with sqlite3.connect(settings.sqlite_path) as conn:
        assert token not in " ".join(str(cell) for row in conn.execute("SELECT * FROM attacks") for cell in row)


def test_a_login_token_from_the_real_app_is_not_a_honeytoken(settings):
    real = foreign_jwt()
    with client_for(settings, watch()) as client:
        client.get("/rest/user/whoami", headers={"Authorization": f"Bearer {real}"})
    assert rows(settings) == []


def test_a_token_from_another_install_is_not_ours(settings):
    other = HoneytokenTracker(b"x" * 32).mint("s", nonce=1, now=0)
    with client_for(settings, watch()) as client:
        client.get("/", headers={"Authorization": f"Bearer {other}"})
    assert rows(settings) == []


# --- the Gate must not depend on any of this ---------------------------------------------

def test_without_a_watch_nothing_changes(settings):
    with client_for(settings, None) as client:
        assert client.get(TRAP, headers={"Authorization": f"Bearer {issued_token()}"}).status_code == 200
    assert rows(settings) == []


def test_watching_is_off_unless_a_key_file_is_configured(settings):
    assert settings.decoy_key_file is None and load_watch(settings) is None


def test_the_gate_creates_the_install_key_and_resolves_trap_paths_on_start(settings, tmp_path):
    key_file = tmp_path / "decoy" / "install.key"
    configured = replace(settings, decoy_key_file=str(key_file), decoy_definition=str(SHIPPED))
    with client_for(configured, None) as client:  # no injected watch: the Gate builds its own
        assert key_file.exists()
        trap = traps.resolve(traps.load_templates(SHIPPED), load_or_create_key(key_file))[0]
        client.get(trap)
    assert rows(configured) == [(trap, "decoy:trap", "trap-hit", "attacker-confirmed")]


def test_the_decoy_and_the_gate_derive_the_same_trap_paths(tmp_path):
    key = load_or_create_key(tmp_path / "install.key")
    gate_side = DecoyWatch.load(SHIPPED, tmp_path / "install.key")
    decoy_side = FakerDecoy.load(SHIPPED, key)
    assert decoy_side.trap_paths and all(gate_side.is_trap(path) for path in decoy_side.trap_paths)


def test_a_missing_or_broken_definition_only_means_no_trap_paths(tmp_path, caplog):
    caplog.set_level(logging.WARNING, logger="gate.decoy")
    broken = tmp_path / "broken.yaml"
    broken.write_text("traps: [not-a-path]\n")
    for definition in (tmp_path / "absent.yaml", broken):
        watch_ = DecoyWatch.load(definition, tmp_path / "install.key")
        assert not watch_.is_trap("/anything")
    assert "no trap paths will be watched" in caplog.text


def test_an_unusable_key_location_never_stops_the_gate(settings, tmp_path):
    blocker = tmp_path / "file-not-dir"
    blocker.write_text("x")
    broken = replace(settings, decoy_key_file=str(blocker / "install.key"))
    assert load_watch(broken) is None
    with client_for(broken, None) as client:
        assert client.get("/").status_code == 200
