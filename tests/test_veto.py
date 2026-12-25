"""The second stage: a flag from the pattern model is withdrawn when the request looks like ordinary input.

``block_threshold`` is set very low so the small test model flags nearly everything; that makes the flag
itself certain and leaves the veto as the only thing under test.
"""

import json
import logging
import shutil
import sqlite3
from dataclasses import replace

import httpx
import pytest
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from brain.brain import PROFILE_FILE, Brain
from brain.profile import Observed, Profile
from gate.config import Settings
from gate.main import create_app

SEARCH = "/rest/products/search"
PHRASES = ["apple juice", "banana", "orange", "lemon", "kiwi", "mango smoothie", "green tea", "fruit punch", "melon",
           "apple", "berry mix", "cherry cola", "pear"]
LOGINS = [("a@example.com", "pw-one-1"), ("b@example.com", "x"), ("c@example.com", "another pass 9"), ("d@example.com", "z!"),
          ("e@example.com", "Qwerty-123"), ("f@example.com", "correct horse")]
FLAG_EVERYTHING = 0.0001


def journeys() -> list[Observed]:
    rows = [Observed("GET", SEARCH, f"q={phrase.replace(' ', '%20')}", "") for phrase in PHRASES]
    rows += [Observed("POST", "/rest/user/login", "", json.dumps({"email": e, "password": p})) for e, p in LOGINS]
    return rows


@pytest.fixture
def folder(tmp_path, trained):
    """A copy of the trained models with a profile beside them."""
    target = tmp_path / "models"
    shutil.copytree(trained[0], target)
    Profile.learn(journeys()).save(target / PROFILE_FILE)
    return target


@pytest.fixture
def brain(folder) -> Brain:
    return Brain.load(folder, block_threshold=FLAG_EVERYTHING)


def test_a_flag_on_ordinary_input_is_withdrawn(brain):
    result = brain.assess(SEARCH, "q=kiwi%20smoothie", "", method="GET")
    assert (result.verdict, result.vetoed) == ("normal", True)
    assert result.score is not None and result.score >= FLAG_EVERYTHING  # the model really did flag it


def test_without_a_method_nothing_is_withdrawn(brain):
    result = brain.assess(SEARCH, "q=kiwi%20smoothie", "")
    assert (result.verdict, result.vetoed) == ("attack", False)


def test_an_attack_with_a_danger_signal_stands_even_in_ordinary_looking_text(brain):
    for query in ("q=1%20OR%201%3D1", "q=x%3B%20ls%20-la", "q=%2Fetc%2Fpasswd", "q=http%3A%2F%2F169.254.169.254%2F"):
        result = brain.assess(SEARCH, query, "", method="GET")
        assert (result.verdict, result.vetoed) == ("attack", False), query


def test_input_that_does_not_look_like_its_field_stands(brain):
    for query in ("q=apple%7B%7D", "q=x%3Cb%3E", "q=" + "a" * 400, "q=%2541", "evil=1", "q=apple&extra=1"):
        assert brain.assess(SEARCH, query, "", method="GET").verdict == "attack", query
    assert brain.assess("/rest/never/seen", "q=apple", "", method="GET").verdict == "attack"
    assert brain.assess(SEARCH, "q=apple", "", method="POST").verdict == "attack"  # nobody posted a search


def test_a_confident_flag_is_never_withdrawn(brain):
    unsure = brain.assess(SEARCH, "q=kiwi", "", method="GET", confident=1.1)
    sure = brain.assess(SEARCH, "q=kiwi", "", method="GET", confident=FLAG_EVERYTHING)
    assert unsure.vetoed and not sure.vetoed and sure.verdict == "attack"


def test_nothing_is_withdrawn_while_the_firewall_is_on_alert(brain):
    assert brain.assess(SEARCH, "q=kiwi", "", tighten=1.0, method="GET").vetoed
    assert brain.assess(SEARCH, "q=kiwi", "", tighten=0.9, method="GET").verdict == "attack"


def test_a_password_field_accepts_anything_a_password_holds_but_an_injection_still_stands(brain):
    ok = brain.assess("/rest/user/login", "", json.dumps({"email": "e@example.com", "password": "Sp@ce & $ymbols!"}), method="POST")
    bad = brain.assess("/rest/user/login", "", json.dumps({"email": "e@example.com", "password": "' OR 1=1--"}), method="POST")
    assert ok.vetoed and bad.verdict == "attack"
    nosql = brain.assess("/rest/user/login", "", '{"email": "e@example.com", "password": {"$ne": null}}', method="POST")
    assert nosql.verdict == "attack"  # a field name never seen: not ordinary


def test_no_profile_means_no_veto_and_nothing_else_changes(tmp_path, trained):
    shutil.copytree(trained[0], tmp_path / "m")
    result = Brain.load(tmp_path / "m", block_threshold=FLAG_EVERYTHING).assess(SEARCH, "q=kiwi", "", method="GET")
    assert (result.verdict, result.vetoed) == ("attack", False)


def test_a_corrupt_profile_turns_the_veto_off_and_does_not_stop_the_brain(folder, caplog):
    (folder / PROFILE_FILE).write_text("{ this is not json")
    with caplog.at_level(logging.WARNING, logger="gate.brain"):
        brain = Brain.load(folder, block_threshold=FLAG_EVERYTHING)
    assert brain.loaded and "veto stays off" in caplog.text
    assert brain.assess(SEARCH, "q=kiwi", "", method="GET").verdict == "attack"


def test_a_failure_inside_the_veto_leaves_the_flag_standing(brain, monkeypatch, caplog):
    monkeypatch.setattr(Profile, "check", lambda *args, **kwargs: 1 / 0)
    with caplog.at_level(logging.ERROR, logger="gate.brain"):
        assert brain.assess(SEARCH, "q=kiwi", "", method="GET").verdict == "attack"
    assert "profile check failed" in caplog.text


def test_a_profile_added_later_is_picked_up_without_a_restart(tmp_path, trained):
    shutil.copytree(trained[0], tmp_path / "m")
    brain = Brain.load(tmp_path / "m", block_threshold=FLAG_EVERYTHING)
    assert brain.assess(SEARCH, "q=kiwi", "", method="GET").verdict == "attack"
    Profile.learn(journeys()).save(tmp_path / "m" / PROFILE_FILE)
    assert brain.reload_if_changed()
    assert brain.assess(SEARCH, "q=kiwi", "", method="GET").vetoed
    (tmp_path / "m" / PROFILE_FILE).unlink()
    assert brain.reload_if_changed()
    assert brain.assess(SEARCH, "q=kiwi", "", method="GET").verdict == "attack"  # removing it removes the veto


# --- inside the Gate --------------------------------------------------------------------------------------------

def forward(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="app")


@pytest.fixture
def settings(tmp_path, folder) -> Settings:
    return Settings(
        upstream_url="http://upstream.test", upstream_timeout=5, log_level="WARNING", log_file=None,
        sqlite_path=str(tmp_path / "attacks.db"), model_dir=str(folder), brain_mode="enforce",
        ban_after_blocks=3, rate_limit_requests=10_000,
    )


def gate(settings: Settings, brain: Brain) -> TestClient:
    return TestClient(create_app(settings, transport=httpx.MockTransport(forward), redis=FakeAsyncRedis(), brain=brain))


def rows(settings: Settings):
    with sqlite3.connect(settings.sqlite_path) as conn:
        return conn.execute("SELECT rule, action, verdict, score IS NOT NULL FROM attacks ORDER BY id").fetchall()


def test_the_gate_forwards_a_vetoed_request_and_writes_it_down(settings, brain):
    with gate(settings, brain) as client:
        assert client.get(SEARCH + "?q=kiwi%20smoothie").status_code == 200
    assert rows(settings) == [("brain:veto", "vetoed", "normal", 1)]


def test_vetoed_requests_are_not_strikes(settings, brain):
    with gate(settings, brain) as client:
        assert [client.get(SEARCH + "?q=kiwi").status_code for _ in range(8)] == [200] * 8  # a ban would start at 3


def test_an_attack_is_still_blocked_and_counted(settings, brain):
    with gate(settings, brain) as client:
        assert client.get(SEARCH + "?q=1%20OR%201%3D1").status_code == 403
    assert rows(settings)[0][:2] == ("brain:pattern", "blocked")


def test_a_fixed_rule_is_never_overruled(settings, brain):
    with gate(settings, brain) as client:
        assert client.get(SEARCH + "?q=%3Cscript%3Ealert(1)%3C/script%3E").status_code == 403
    assert [r[0] for r in rows(settings)] == ["xss-script-tag"]


def test_the_switch_turns_the_veto_off(settings, brain):
    with gate(replace(settings, brain_veto=False), brain) as client:
        assert client.get(SEARCH + "?q=kiwi%20smoothie").status_code == 403
    assert rows(settings)[0][:2] == ("brain:pattern", "blocked")


def test_a_vetoed_request_never_goes_to_the_decoy(settings, brain):
    with gate(replace(settings, decoy_mode="shadow"), brain) as client:
        assert client.get(SEARCH + "?q=kiwi%20smoothie").status_code == 200
    assert [r[0] for r in rows(settings)] == ["brain:veto"]  # no "decoy:uncertain-attack" row


def test_shadow_mode_logs_a_vetoed_request_as_vetoed_not_as_an_attack(settings, brain):
    with gate(replace(settings, brain_mode="shadow"), brain) as client:
        assert client.get(SEARCH + "?q=kiwi").status_code == 200
        assert client.get(SEARCH + "?q=1%20OR%201%3D1").status_code == 200
    assert [r[:2] for r in rows(settings)] == [("brain:veto", "vetoed"), ("brain:pattern", "shadow-block")]
