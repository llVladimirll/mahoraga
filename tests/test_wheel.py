"""The Wheel (6a): which decoy samples it may learn from, the turn log, and the wiring around it."""

import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from memory.attack_log import AttackLog
from memory.samples import SampleStore
from tests.test_decoy_routing import ATTACK_URL, CLIENT_IP, KEY, Rig, settings  # noqa: F401  (fixture)
from wheel.config import WheelSettings
from wheel.confirm import NotReady, collect
from wheel.run import main, run_turn
from wheel.turns import TurnLog

ROOT = Path(__file__).parent.parent
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)


class Db:
    """A scratch database with the Gate's tables, and helpers that write rows with chosen timestamps."""

    def __init__(self, path: Path) -> None:
        self.path = str(path)
        AttackLog(self.path)
        SampleStore(self.path)

    def signal(self, session: str, rule: str, action: str, *, score: float | None = None, age_hours: float = 1) -> None:
        with closing(sqlite3.connect(self.path)) as conn:
            conn.execute(
                "INSERT INTO attacks (ts, client_ip, method, path, query, rule, action, score, session)"
                " VALUES (?, '10.0.0.1', 'GET', '/', '', ?, ?, ?, ?)",
                (_ts(age_hours), rule, action, score, session),
            )
            conn.commit()

    def sample(self, session: str, path: str = "/x", query: str = "", body: str = "", *,
               reason: str = "unusual", age_hours: float = 1) -> None:
        with closing(sqlite3.connect(self.path)) as conn:
            conn.execute(
                "INSERT INTO samples (ts, session, method, path, query, body, source, reason)"
                " VALUES (?, ?, 'GET', ?, ?, ?, 'decoy', ?)",
                (_ts(age_hours), session, path, query, body, reason),
            )
            conn.commit()

    def rule_hits(self, session: str, count: int, rule: str = "sqli-union-select") -> None:
        for _ in range(count):
            self.signal(session, rule, "blocked")


def _ts(age_hours: float) -> str:
    return (NOW - timedelta(hours=age_hours)).isoformat()


@pytest.fixture
def db(tmp_path) -> Db:
    return Db(tmp_path / "wheel.db")


def wheel_settings(db: Db, **overrides) -> WheelSettings:
    return WheelSettings(sqlite_path=db.path, **overrides)


def learned(db: Db, **overrides):
    return collect(wheel_settings(db, **overrides), NOW)


# --- who counts as a confirmed attacker --------------------------------------------------

def test_a_session_that_hit_a_trap_is_confirmed(db):
    db.signal("s1", "decoy:trap", "trap-hit")
    db.sample("s1", "/rest/admin/export")
    result = learned(db)
    assert [(s.session, s.confirmed_by) for s in result.samples] == [("s1", "trap")]


def test_a_session_that_used_a_honeytoken_is_confirmed(db):
    db.signal("s1", "decoy:honeytoken", "honeytoken-used")
    db.sample("s1")
    assert [s.confirmed_by for s in learned(db).samples] == ["honeytoken"]


def test_a_trap_hit_outranks_a_honeytoken_in_the_record(db):
    db.signal("s1", "decoy:honeytoken", "honeytoken-used")
    db.signal("s1", "decoy:trap", "trap-hit")
    db.sample("s1")
    assert learned(db).samples[0].confirmed_by == "trap"


def test_enough_blocked_attacks_confirm_a_session(db):
    db.rule_hits("s1", 3)
    db.sample("s1")
    assert [s.confirmed_by for s in learned(db).samples] == ["rules"]


def test_one_or_two_blocked_attacks_are_not_enough(db):
    """A real user who hit one fixed-rule false positive must not become a training example."""
    db.rule_hits("s1", 2)
    db.sample("s1")
    result = learned(db)
    assert result.samples == [] and result.stats["unconfirmed"] == 1


def test_the_threshold_is_configurable(db):
    db.rule_hits("s1", 2)
    db.sample("s1")
    assert len(learned(db, min_rule_hits=2).samples) == 1


def test_a_shadow_block_counts_like_a_block(db):
    for _ in range(3):
        db.signal("s1", "sqli-union-select", "shadow-block")
    db.sample("s1")
    assert len(learned(db).samples) == 1


@pytest.mark.parametrize("score, counts", [(0.95, True), (0.9, True), (0.89, False), (None, False)])
def test_pattern_model_hits_count_only_when_confident(db, score, counts):
    for _ in range(3):
        db.signal("s1", "brain:pattern", "blocked", score=score)
    db.sample("s1")
    assert (len(learned(db).samples) == 1) is counts


@pytest.mark.parametrize("rule, action", [
    ("rate-limit", "throttled"),
    ("exit-guard:emails", "response-blocked"),
    ("decoy:uncertain-attack", "decoyed"),
    ("decoy:unavailable", "blocked"),
    ("wheel:sqli-family", "blocked"),  # the Wheel's own rules must never confirm their own victims
])
def test_other_kinds_of_rows_are_not_evidence_of_an_attack(db, rule, action):
    for _ in range(20):
        db.signal("s1", rule, action, score=0.99)
    db.sample("s1")
    assert learned(db).samples == []


def test_a_confirmed_session_does_not_confirm_another(db):
    db.signal("attacker", "decoy:trap", "trap-hit")
    db.sample("attacker", "/a")
    db.sample("innocent", "/b")
    result = learned(db)
    assert [s.session for s in result.samples] == ["attacker"] and result.stats["unconfirmed"] == 1


def test_samples_without_any_signal_are_never_learned(db):
    for index in range(10):
        db.sample("s1", f"/p{index}")
    assert learned(db).samples == []


# --- one visit, not a whole history (a shared address must not vouch for strangers) ------

def test_a_sample_from_long_before_the_trap_hit_is_not_learned(db):
    """The session is derived from the client address: behind a NAT it can be many people."""
    db.signal("nat", "decoy:trap", "trap-hit", age_hours=1)
    db.sample("nat", "/attacker", age_hours=1)
    db.sample("nat", "/someone-else-days-ago", age_hours=60)
    db.sample("nat", "/someone-else-hours-later", age_hours=1 + 5)
    result = learned(db)
    assert [s.path for s in result.samples] == ["/attacker"] and result.stats["out_of_visit"] == 2


def test_samples_just_before_and_after_the_signal_belong_to_the_same_visit(db):
    db.signal("s1", "decoy:trap", "trap-hit", age_hours=1)
    db.sample("s1", "/before", age_hours=1.2)  # 12 minutes earlier
    db.sample("s1", "/after", age_hours=0.8)  # 12 minutes later
    assert {s.path for s in learned(db).samples} == {"/before", "/after"}


def test_the_visit_length_is_configurable(db):
    db.signal("s1", "decoy:trap", "trap-hit", age_hours=1)
    db.sample("s1", "/two-hours-later", age_hours=-1)
    assert learned(db).samples == []
    assert len(learned(db, visit=timedelta(hours=3)).samples) == 1


def test_a_second_visit_needs_its_own_evidence(db):
    db.signal("s1", "decoy:trap", "trap-hit", age_hours=48)
    db.sample("s1", "/first-visit", age_hours=48)
    db.sample("s1", "/second-visit", age_hours=2)
    assert [s.path for s in learned(db).samples] == ["/first-visit"]
    db.signal("s1", "decoy:honeytoken", "honeytoken-used", age_hours=2)
    assert {s.path for s in learned(db).samples} == {"/first-visit", "/second-visit"}


def test_rule_hits_only_vouch_for_the_visit_they_happened_in(db):
    db.rule_hits("s1", 3)  # all at age 1h
    db.sample("s1", "/same-visit", age_hours=1)
    db.sample("s1", "/much-later", age_hours=30)
    assert [s.path for s in learned(db).samples] == ["/same-visit"]


def test_a_lone_rule_hit_near_a_sample_does_not_vouch_for_it(db):
    db.rule_hits("s1", 2)  # below the threshold: not evidence at all
    db.sample("s1", "/near", age_hours=1)
    assert learned(db).samples == []


# --- bounds on what one session or one turn can contribute -------------------------------

def test_old_evidence_is_ignored(db):
    db.signal("s1", "decoy:trap", "trap-hit", age_hours=24 * 8)  # confirmation is older than the 7-day window
    db.sample("s1")
    assert learned(db).samples == []


def test_old_samples_are_ignored_even_from_a_confirmed_session(db):
    db.signal("s1", "decoy:trap", "trap-hit")
    db.sample("s1", "/old", age_hours=24 * 8)
    db.sample("s1", "/new")
    assert [s.path for s in learned(db).samples] == ["/new"]


def test_duplicates_collapse_including_encoded_variants(db):
    db.signal("s1", "decoy:trap", "trap-hit")
    db.sample("s1", "/search", "q=' OR 1=1")
    db.sample("s1", "/search", "q=%27%20OR%201%3D1")
    db.sample("s1", "/SEARCH", "q=' or 1=1")
    result = learned(db)
    assert len(result.samples) == 1 and result.stats["duplicates"] == 2


def test_one_session_cannot_flood_the_training_set(db):
    """An attacker who earned a trap hit still gets only a bounded say."""
    db.signal("s1", "decoy:trap", "trap-hit")
    for index in range(500):
        db.sample("s1", f"/p{index}")
    result = learned(db, session_cap=50)
    assert len(result.samples) == 50 and result.stats["session_capped"] == 450


def test_one_turn_is_capped_and_keeps_the_newest_evidence(db):
    for session in ("a", "b", "c"):
        db.signal(session, "decoy:trap", "trap-hit")
    for hours, session in ((5, "a"), (4, "b"), (3, "c"), (2, "a"), (1, "b")):
        db.sample(session, f"/h{hours}", age_hours=hours)
    result = learned(db, max_samples=3, visit=timedelta(days=1))
    assert [s.path for s in result.samples] == ["/h3", "/h2", "/h1"]  # oldest first, but the freshest three
    assert result.stats["over_limit"] == 2


def test_samples_come_back_oldest_first_with_their_fields(db):
    db.signal("s1", "decoy:trap", "trap-hit")
    db.sample("s1", "/first", "q=1", "", reason="uncertain-attack", age_hours=2)
    db.sample("s1", "/second", "q=2", "{}", reason="sticky", age_hours=1)
    first, second = learned(db, visit=timedelta(hours=3)).samples
    assert (first.path, first.query, first.reason) == ("/first", "q=1", "uncertain-attack")
    assert (second.path, second.body, second.reason) == ("/second", "{}", "sticky")


def test_stats_account_for_every_sample(db):
    db.signal("a", "decoy:trap", "trap-hit")
    db.sample("a", "/1")
    db.sample("a", "/1")
    db.sample("b", "/2")
    stats = learned(db).stats
    assert stats["seen"] == 3 and stats["kept"] == 1 and stats["duplicates"] == 1 and stats["unconfirmed"] == 1
    assert stats["confirmed_sessions"] == 1


# --- the Wheel only reads what the Gate wrote --------------------------------------------

def test_the_wheel_cannot_write_to_the_gates_tables(db):
    from wheel.confirm import _open_read_only

    with closing(_open_read_only(db.path)) as conn, pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM attacks")


def test_an_old_database_without_the_session_column_gives_a_clear_error(tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY, ts TEXT, rule TEXT, action TEXT, score REAL)")
        conn.execute("CREATE TABLE samples (id INTEGER PRIMARY KEY, ts TEXT)")
        conn.commit()
    with pytest.raises(NotReady, match="start the Gate once"):
        collect(WheelSettings(sqlite_path=str(path)), NOW)


def test_the_gate_upgrades_an_old_attack_log_in_place(tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, client_ip TEXT NOT NULL,"
                     " method TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL, rule TEXT NOT NULL, action TEXT NOT NULL)")
        conn.execute("INSERT INTO attacks VALUES (1, 't', 'ip', 'GET', '/', '', 'r', 'blocked')")
        conn.commit()
    AttackLog(str(path))
    with closing(sqlite3.connect(path)) as conn:
        assert "session" in {row[1] for row in conn.execute("PRAGMA table_info(attacks)")}
        assert conn.execute("SELECT count(*) FROM attacks").fetchone()[0] == 1  # history kept


# --- the Gate gives rows the session the Wheel joins on ----------------------------------

def test_gate_rows_and_samples_share_the_same_opaque_session(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)
        rig.get(rig.decoy.trap_paths[0])
        rig.get("/api/Users")
        attack_sessions = {s for (s,) in rig.rows("attacks", "session")}
        sample_sessions = {s for (s,) in rig.rows("samples", "session")}
    assert attack_sessions == sample_sessions and len(attack_sessions) == 1
    session = attack_sessions.pop()
    assert len(session) == 16 and CLIENT_IP not in session


def test_the_wheel_confirms_a_real_gate_session_end_to_end(settings, tmp_path):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)  # decoyed
        rig.get(rig.decoy.trap_paths[0])  # trap hit: confirms the session
        rig.get("/api/Users")  # sticky
        result = collect(WheelSettings(sqlite_path=rig.settings.sqlite_path))
    assert {s.confirmed_by for s in result.samples} == {"trap"} and len(result.samples) == 3


def test_a_real_gate_session_with_no_signal_is_not_learned(settings):  # noqa: F811
    with Rig(settings, mode="on") as rig:
        rig.get(ATTACK_URL)  # decoyed but never confirmed
        result = collect(WheelSettings(sqlite_path=rig.settings.sqlite_path))
    assert result.samples == [] and result.stats["unconfirmed"] == 1


def test_rows_have_no_session_when_there_is_no_install_key(settings):  # noqa: F811
    with Rig(settings, mode="off", with_watch=False) as rig:
        rig.get("/rest/products/search?q=%27%20UNION%20SELECT%20NULL--")
        assert rig.rows("attacks", "session") == [(None,)]


# --- turns -------------------------------------------------------------------------------

def test_a_turn_is_logged_with_what_it_saw(db):
    db.signal("s1", "decoy:trap", "trap-hit")
    db.sample("s1")
    db.sample("s2")
    summary = run_turn(wheel_settings(db), NOW)
    turn = TurnLog(db.path).recent()[0]
    assert (turn["status"], turn["finished_at"] is not None) == ("collected", True)
    assert json.loads(turn["summary"]) == summary
    assert summary["kept"] == 1 and summary["unconfirmed"] == 1 and summary["out_of_visit"] == 0 and summary["turn"] == turn["id"]


def test_turns_are_numbered_in_order(db):
    first, second = run_turn(wheel_settings(db), NOW)["turn"], run_turn(wheel_settings(db), NOW)["turn"]
    assert second == first + 1
    assert [row["id"] for row in TurnLog(db.path).recent()] == [second, first]


def test_a_failed_turn_is_recorded_and_raised(tmp_path):
    path = tmp_path / "bare.db"
    with closing(sqlite3.connect(path)) as conn:  # no Gate tables at all
        conn.execute("CREATE TABLE unrelated (x)")
        conn.commit()
    with pytest.raises(NotReady):
        run_turn(WheelSettings(sqlite_path=str(path)), NOW)
    turn = TurnLog(str(path)).recent()[0]
    assert turn["status"] == "failed" and "start the Gate once" in json.loads(turn["summary"])["error"]


def test_main_runs_one_turn_from_the_environment(db, monkeypatch):
    monkeypatch.setenv("SQLITE_PATH", db.path)
    assert main([]) == 0
    assert TurnLog(db.path).recent()[0]["status"] == "collected"


def test_main_reports_failure_with_a_nonzero_exit(tmp_path, monkeypatch):
    path = tmp_path / "bare.db"
    sqlite3.connect(path).close()
    monkeypatch.setenv("SQLITE_PATH", str(path))
    assert main([]) == 1


def test_settings_from_the_environment_and_validation(monkeypatch):
    monkeypatch.setenv("WHEEL_WINDOW_DAYS", "2")
    monkeypatch.setenv("WHEEL_MIN_RULE_HITS", "5")
    monkeypatch.setenv("BRAIN_CONFIDENT_THRESHOLD", "0.8")
    loaded = WheelSettings.from_env()
    monkeypatch.setenv("WHEEL_VISIT_MINUTES", "10")
    loaded = WheelSettings.from_env()
    assert (loaded.window, loaded.min_rule_hits, loaded.confident_score) == (timedelta(days=2), 5, 0.8)
    assert loaded.visit == timedelta(minutes=10)
    for bad in ({"min_rule_hits": 0}, {"session_cap": 0}, {"max_samples": 0}, {"visit": timedelta(0)},
                {"window": timedelta(0)}, {"confident_score": 0}, {"confident_score": 1.5}):
        with pytest.raises(ValueError):
            WheelSettings(**bad)


# --- how the Wheel ships -----------------------------------------------------------------

def compose_services() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]


def test_the_wheel_is_optional_and_not_in_the_request_path():
    services = compose_services()
    assert services["wheel"]["profiles"] == ["wheel"]
    assert "wheel" not in services["gate"].get("depends_on", [])
    assert "ports" not in services["wheel"]


def test_the_wheel_is_locked_down_and_off_the_decoy_network():
    wheel = compose_services()["wheel"]
    assert wheel["read_only"] is True
    assert wheel["cap_drop"] == ["ALL"] and "no-new-privileges:true" in wheel["security_opt"]
    assert "decoy-net" not in wheel.get("networks", [])  # nothing the decoy could reach it through
    assert wheel["volumes"] == ["./data:/app/data"]  # no decoy key, no definitions


def test_the_wheel_image_contains_every_package_it_imports():
    copied = {m.group(1) for m in re.finditer(r"^COPY (\w+)/ ", (ROOT / "wheel" / "Dockerfile").read_text(), re.MULTILINE)}
    imported = set()
    for source in (ROOT / "wheel").glob("*.py"):
        imported |= set(re.findall(r"^(?:from|import) (brain|decoy|gate|memory|exit_guard)\b", source.read_text(), re.MULTILINE))
    assert imported <= copied, f"Wheel image is missing: {sorted(imported - copied)}"
    assert "gate" not in imported  # the Wheel must not depend on the request path
