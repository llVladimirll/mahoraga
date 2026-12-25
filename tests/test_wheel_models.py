"""The Wheel (6c): versioned models, the promotion exam, retraining and rule retirement."""

import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np
import pytest
from fakeredis import FakeRedis

import wheel.models as wheel_models
from brain.brain import Brain, models_folder
from wheel.config import WheelSettings
from wheel.confirm import Collection, Sample
from wheel.exam import Corpora, ExamResult, handwritten_attacks, handwritten_odd, run_exam, synthetic_normal
from wheel.modelstore import ModelStore
from wheel.models import retrain_if_due
from wheel.retrain import fit, load_base, load_bundle, split_holdout
from wheel.rulestore import RuleStore
from wheel.turns import TurnLog

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
SEARCH = "/rest/products/search"


# --- helpers -----------------------------------------------------------------------------

class Stub:
    """A stand-in model: attack probability 0.9 for text containing a marker word, else 0.1."""

    def __init__(self, *markers: str) -> None:
        self.markers = markers

    def predict_proba(self, texts):
        p = np.array([0.9 if any(m in t for m in self.markers) else 0.1 for t in texts])
        return np.column_stack([1 - p, p])


def bundle(*markers: str) -> dict:
    return {"kind": "tfidf-logreg", "model": Stub(*markers), "block_threshold": 0.5}


def requests(prefix: str, count: int, path: str = "/x") -> list[tuple[str, str, str]]:
    return [(path, f"q={prefix}{i:03d}", "") for i in range(count)]  # zero-padded: "apple007" matches one request


def corpora(**overrides) -> Corpora:
    base = dict(normal=requests("apple", 100), odd_and_real=requests("odd", 10),
                old_attacks=requests("oldattack", 20), learned_holdout=requests("newattack", 6))
    return Corpora(**{**base, **overrides})


def format_family(count: int = 36) -> list[tuple[str, str, str]]:
    """A family the small test model has never seen and misses completely."""
    payloads = (["%s" * n + "%n" for n in range(2, 14)] + [f"%x.%x.%x.{n}%x" for n in range(12)]
                + [f"%08x.%08x.{n}.%s%s" for n in range(12)])
    return [(SEARCH, "q=" + quote(p, safe=""), "") for p in payloads[:count]]


def poisoned_family(count: int = 36) -> list[tuple[str, str, str]]:
    """Ordinary sentences about SQL, labelled as an attack: what a careless or hostile 'confirmed' session could feed in.
    A model that learns them would flag harmless input, so the exam has to refuse it."""
    words = ("keyword", "command", "clause", "statement", "operator", "function", "word", "term")
    return [(SEARCH, "q=" + quote(f"SELECT is a SQL {words[n % len(words)]} and DROP is another {n}", safe=""), "")
            for n in range(count)]


def sample(index: int, request: tuple[str, str, str]) -> Sample:
    path, query, body = request
    return Sample(index, NOW.isoformat(), "sess", "GET", path, query, body, "unusual", "trap")


def collection(requests_: list[tuple[str, str, str]], innocent=()) -> Collection:
    return Collection(samples=[sample(i, r) for i, r in enumerate(requests_)], stats={}, innocent=list(innocent))


# --- the versioned store -----------------------------------------------------------------

@pytest.fixture
def store(tmp_path) -> ModelStore:
    (tmp_path / "pattern.joblib").write_bytes(b"original")
    return ModelStore(tmp_path)


def make_version(store: ModelStore, name: str = "x") -> int:
    version = store.next_version()
    (store.stage(version) / "pattern.joblib").write_bytes(name.encode())
    store.commit(version)
    return version


def test_an_empty_store_has_no_versions_and_uses_the_original_models(store):
    assert store.versions() == [] and store.current_version() is None
    assert store.next_version() == 1 and store.baseline_dir() == store.root


def test_promoting_switches_current_with_a_relative_link(store):
    version = make_version(store)
    store.promote(version)
    assert store.current_version() == version
    assert os_readlink(store.root / "current") == f"versions/{version}"  # relative: valid in every container
    assert store.baseline_dir() == store.root / "current"


def os_readlink(path: Path) -> str:
    import os
    return os.readlink(path)


def test_a_version_exists_only_after_it_is_committed(store):
    staging = store.stage(1)
    (staging / "pattern.joblib").write_bytes(b"half")
    assert store.versions() == [] and store.next_version() == 1  # a partial write is invisible
    store.discard(1)
    assert not staging.exists()


def test_staging_again_starts_from_an_empty_folder(store):
    (store.stage(1) / "stale").write_text("left over from a crash")
    assert list(store.stage(1).iterdir()) == []


def test_promoting_an_unknown_version_is_refused(store):
    with pytest.raises(ValueError):
        store.promote(7)


def test_rollback_walks_back_one_version_then_to_the_original_models(store):
    first, second = make_version(store), make_version(store)
    store.promote(first)
    store.promote(second)
    assert store.rollback() == f"version {first}" and store.current_version() == first
    assert store.rollback() == "the original models" and store.current_version() is None
    assert (store.root / "pattern.joblib").read_bytes() == b"original"  # never touched
    with pytest.raises(ValueError):
        store.rollback()


def test_pruning_keeps_the_newest_and_never_the_one_in_use(store):
    versions = [make_version(store) for _ in range(5)]
    store.promote(versions[0])  # in use, but the oldest
    assert store.prune(keep=2) == [versions[1], versions[2]]
    assert store.versions() == [versions[0], versions[3], versions[4]]


def test_the_brain_reads_a_promoted_version(store, trained):
    shutil.copy(trained[0] / "pattern.joblib", store.root / "pattern.joblib")
    bundle_ = joblib.load(store.root / "pattern.joblib")
    version = store.next_version()
    joblib.dump({**bundle_, "block_threshold": 0.321}, store.stage(version) / "pattern.joblib")
    store.commit(version)
    store.promote(version)
    assert models_folder(store.root) == store.root / "current"
    assert Brain.load(store.root)._models.block == pytest.approx(0.321)


# --- the exam ----------------------------------------------------------------------------

@pytest.fixture
def exam_settings() -> WheelSettings:
    return WheelSettings()


def test_a_candidate_that_learned_without_costing_anything_passes(exam_settings):
    result = run_exam(bundle("oldattack"), bundle("oldattack", "newattack"), corpora(), exam_settings)
    assert result.passed and result.failures == []
    assert result.metrics["learned_recall_baseline"] == 0 and result.metrics["learned_recall_candidate"] == 1


def test_more_false_positives_on_normal_traffic_fail_the_exam(exam_settings):
    result = run_exam(bundle("oldattack"), bundle("oldattack", "newattack", "apple007"), corpora(), exam_settings)
    assert not result.passed and result.failures[0].startswith("false-positives-rose")


def test_a_tiny_rise_within_the_allowance_is_tolerated():
    lenient = WheelSettings(max_fpr_increase=0.02)
    assert run_exam(bundle("oldattack"), bundle("oldattack", "newattack", "apple007"), corpora(), lenient).passed


def test_newly_flagging_harmless_input_fails_the_exam(exam_settings):
    result = run_exam(bundle("oldattack"), bundle("oldattack", "newattack", "odd001", "odd002"), corpora(), exam_settings)
    assert not result.passed and any(f.startswith("harmless-input-flagged") for f in result.failures)


def test_one_extra_flag_on_harmless_input_is_within_the_allowance(exam_settings):
    assert run_exam(bundle("oldattack"), bundle("oldattack", "newattack", "odd001"), corpora(), exam_settings).passed


def test_flags_the_baseline_already_had_are_not_held_against_the_candidate(exam_settings):
    both = run_exam(bundle("oldattack", "odd001", "odd002", "odd003"), bundle("oldattack", "newattack", "odd001", "odd002", "odd003"),
                    corpora(), exam_settings)
    assert both.passed


def test_forgetting_old_attacks_fails_the_exam(exam_settings):
    # the candidate keeps flagging only oldattack000 to oldattack009: half of the old attacks are forgotten
    result = run_exam(bundle("oldattack"), bundle("newattack", "oldattack00"), corpora(), exam_settings)
    assert not result.passed and any(f.startswith("old-attacks-missed") for f in result.failures)


def test_a_candidate_that_learned_nothing_is_not_promoted(exam_settings):
    result = run_exam(bundle("oldattack"), bundle("oldattack"), corpora(), exam_settings)
    assert not result.passed and any(f.startswith("nothing-learned") for f in result.failures)


def test_a_baseline_that_already_catches_everything_leaves_nothing_to_gain(exam_settings):
    result = run_exam(bundle("oldattack", "newattack"), bundle("oldattack", "newattack"), corpora(), exam_settings)
    assert not result.passed and any(f.startswith("nothing-learned") for f in result.failures)


def test_without_held_out_samples_the_exam_cannot_pass(exam_settings):
    result = run_exam(bundle("oldattack"), bundle("oldattack", "newattack"), corpora(learned_holdout=[]), exam_settings)
    assert not result.passed and "no-held-out-samples" in result.failures


def test_every_failed_check_is_reported_not_just_the_first(exam_settings):
    result = run_exam(bundle("oldattack"), bundle("apple001", "apple002", "odd001", "odd002", "odd003"), corpora(), exam_settings)
    assert len(result.failures) >= 3


def test_each_model_is_judged_by_its_own_threshold(exam_settings):
    strict = {**bundle("oldattack", "newattack"), "block_threshold": 0.95}  # 0.9 no longer reaches it
    assert not run_exam(bundle("oldattack"), strict, corpora(), exam_settings).passed


def test_the_exam_corpora_are_stable_and_never_empty():
    assert synthetic_normal(50) == synthetic_normal(50)  # the same normal traffic every time
    assert len(handwritten_attacks()) > 100 and len(handwritten_odd()) > 50


# --- retraining --------------------------------------------------------------------------

def test_the_holdout_split_is_stable_and_by_content():
    family = format_family()
    training, held = split_holdout(family)
    assert sorted(training + held) == sorted(family) and held and len(held) < len(family) / 2
    assert split_holdout(list(reversed(family))) == (list(reversed(training)), list(reversed(held)))
    assert split_holdout(family[:20])[1] == [r for r in held if r in family[:20]]  # a sample never changes side


def test_a_damaged_or_missing_model_is_no_baseline(tmp_path):
    assert load_bundle(tmp_path) is None
    (tmp_path / "pattern.joblib").write_bytes(b"not a model")
    assert load_bundle(tmp_path) is None
    joblib.dump({"kind": "mystery", "model": 1, "block_threshold": 0.5}, tmp_path / "pattern.joblib")
    assert load_bundle(tmp_path) is None


@pytest.fixture
def lab(tmp_path, trained):
    """A model folder, generated training data and settings for a fast, lenient-enough retrain."""
    models = tmp_path / "models"
    shutil.copytree(trained[0], models)
    settings = WheelSettings(
        sqlite_path=str(tmp_path / "wheel.db"), model_dir=str(models), train_data=str(trained[0].parent / "dataset.csv"),
        train_fast=True, train_seed=3, exam_normal_size=200, min_retrain_samples=8, retrain_cooldown=timedelta(0),
        max_extra_odd_flags=100, max_fpr_increase=0.05,  # this model is small and noisy: the exam logic is tested above
    )
    return settings, RuleStore(FakeRedis()), TurnLog(settings.sqlite_path)


def test_a_candidate_learns_a_family_the_baseline_missed(lab):
    settings, _, _ = lab
    baseline = load_bundle(Path(settings.model_dir))
    training, held = split_holdout(format_family())
    candidate = fit(baseline["kind"], load_base(settings), training, settings)
    from wheel.exam import flagged
    assert flagged(baseline, held).sum() == 0 and flagged(candidate, held).all()
    assert candidate["kind"] == baseline["kind"] and 0 < candidate["block_threshold"] < 1


def test_the_candidate_is_the_same_kind_of_model_as_the_one_in_use(lab):
    settings, _, _ = lab
    small = [s for s in load_base(settings) if s.split in ("train", "test")][::8]  # every 8th row keeps both classes
    forest = fit("random-forest", small, [], settings)
    assert forest["kind"] == "random-forest"


# --- promotion, end to end ---------------------------------------------------------------

def test_a_passing_candidate_is_promoted_and_the_gate_can_load_it(lab):
    settings, rules, turns = lab
    result = retrain_if_due(collection(format_family()), rules, turns, 1, settings, NOW)
    assert result["status"] == "promoted" and result["version"] == 1
    store = ModelStore(settings.model_dir)
    assert store.current_version() == 1 and (store.root / "current" / "pattern.joblib").exists()
    assert (store.root / "current" / "anomaly.joblib").exists()  # a complete version
    assert store.versions_dir.joinpath("1.partial").exists() is False
    assert Brain.load(settings.model_dir).assess(SEARCH, quote("%s%s%s%s%n", safe=""), "").verdict == "attack"
    row = turns.models()[0]
    assert (row["status"], row["version"]) == ("promoted", 1) and json.loads(row["failures"]) == []
    assert json.loads(row["metrics"])["learned_recall_candidate"] == 1


def test_a_rejected_candidate_leaves_the_live_model_alone(lab, monkeypatch):
    settings, rules, turns = lab
    before = (Path(settings.model_dir) / "pattern.joblib").read_bytes()
    monkeypatch.setattr(wheel_models, "run_exam", lambda *a, **k: ExamResult(False, ["old-attacks-missed (1 -> 0.5)"], {"x": 1}))
    result = retrain_if_due(collection(format_family()), rules, turns, 1, settings, NOW)
    assert result["status"] == "rejected" and result["failures"] == ["old-attacks-missed (1 -> 0.5)"]
    store = ModelStore(settings.model_dir)
    assert store.current_version() is None and store.versions() == []
    assert not list(store.versions_dir.glob("*.partial"))  # no half-written folder left behind
    assert (Path(settings.model_dir) / "pattern.joblib").read_bytes() == before
    assert turns.models()[0]["status"] == "rejected"


def test_the_strict_exam_rejects_a_family_that_costs_harmless_input(lab):
    settings, rules, turns = lab
    strict = replace(settings, max_extra_odd_flags=0, max_fpr_increase=0.0)
    result = retrain_if_due(collection(poisoned_family()), rules, turns, 1, strict, NOW)
    assert result["status"] == "rejected" and result["learned_recall_candidate"] == 1  # learned, but at a price
    assert any(failure.startswith("harmless-input-flagged") for failure in result["failures"])
    assert ModelStore(settings.model_dir).current_version() is None


def test_a_training_error_is_recorded_and_never_stops_the_turn(lab, monkeypatch):
    settings, rules, turns = lab

    def explode(*args, **kwargs):
        raise MemoryError("out of memory")

    monkeypatch.setattr(wheel_models, "fit", explode)
    result = retrain_if_due(collection(format_family()), rules, turns, 1, settings, NOW)
    assert result["status"] == "failed" and "MemoryError" in result["error"]
    store = ModelStore(settings.model_dir)
    assert store.versions() == [] and not list(store.versions_dir.glob("*.partial"))
    assert turns.models()[0]["status"] == "failed"


def test_held_out_samples_never_reach_training(lab, monkeypatch):
    settings, rules, turns = lab
    seen = {}
    real_fit = wheel_models.fit

    def spy(kind, base, learned, settings_):
        seen["learned"] = list(learned)
        return real_fit(kind, base, learned, settings_)

    monkeypatch.setattr(wheel_models, "fit", spy)
    retrain_if_due(collection(format_family()), rules, turns, 1, settings, NOW)
    _, held = split_holdout(format_family())
    assert held and not set(held) & set(seen["learned"]) and set(seen["learned"]) <= set(format_family())


def test_families_learned_in_earlier_turns_are_remembered(lab, monkeypatch):
    settings, rules, turns = lab
    earlier = [(SEARCH, "q=earlier-family-" + str(i), "") for i in range(3)]
    turns.remember_rule(1, "f-old", "x", 3, 3, NOW + timedelta(hours=1),
                        [{"path": p, "query": q, "body": b} for p, q, b in earlier])
    captured = {}
    real_fit = wheel_models.fit
    real_exam = wheel_models.run_exam

    def spy_fit(kind, base, learned, settings_):
        captured["training"] = list(learned)
        return real_fit(kind, base, learned, settings_)

    def spy_exam(base, cand, corpora_, settings_):
        captured["old"] = list(corpora_.old_attacks)
        return real_exam(base, cand, corpora_, settings_)

    monkeypatch.setattr(wheel_models, "fit", spy_fit)
    monkeypatch.setattr(wheel_models, "run_exam", spy_exam)
    retrain_if_due(collection(format_family()), rules, turns, 2, settings, NOW)
    assert set(earlier) <= set(captured["training"]) and set(earlier) <= set(captured["old"])


def test_innocent_decoyed_requests_are_part_of_the_normal_side_of_the_exam(lab, monkeypatch):
    settings, rules, turns = lab
    seen = {}
    real_exam = wheel_models.run_exam
    monkeypatch.setattr(wheel_models, "run_exam",
                        lambda b, c, corpora_, s: seen.update(odd=corpora_.odd_and_real) or real_exam(b, c, corpora_, s))
    innocent = [sample(99, (SEARCH, "q=just-a-real-user", ""))]
    retrain_if_due(collection(format_family(), innocent), rules, turns, 1, settings, NOW)
    assert (SEARCH, "q=just-a-real-user", "") in seen["odd"]


# --- when it runs ------------------------------------------------------------------------

def test_retraining_can_be_switched_off(lab):
    settings, rules, turns = lab
    assert retrain_if_due(collection(format_family()), rules, turns, 1, replace(settings, retrain=False), NOW) == {"status": "off"}


def test_too_few_confirmed_samples_do_not_trigger_a_retrain(lab):
    settings, rules, turns = lab
    result = retrain_if_due(collection(format_family(5)), rules, turns, 1, settings, NOW)
    assert result == {"status": "skipped", "reason": "too-few-samples", "samples": 5}


def test_browsing_only_requests_do_not_count_as_samples(lab):
    settings, rules, turns = lab
    browsing = [("/rest/products", "", "")] * 30  # no input: reconnaissance, not an attack payload
    assert retrain_if_due(collection(browsing), rules, turns, 1, settings, NOW)["reason"] == "too-few-samples"


def test_there_is_no_retrain_without_a_first_model(lab):
    settings, rules, turns = lab
    empty = Path(settings.model_dir).parent / "nothing"
    empty.mkdir()
    result = retrain_if_due(collection(format_family()), rules, turns, 1, replace(settings, model_dir=str(empty)), NOW)
    assert result == {"status": "skipped", "reason": "no-baseline"}


def test_the_cooldown_applies_after_any_attempt_promoted_or_not(lab, monkeypatch):
    settings, rules, turns = lab
    timed = replace(settings, retrain_cooldown=timedelta(hours=6))
    monkeypatch.setattr(wheel_models, "run_exam", lambda *a, **k: ExamResult(False, ["nothing-learned"], {}))
    first = retrain_if_due(collection(format_family()), rules, turns, 1, timed, datetime.now(timezone.utc))
    assert first["status"] == "rejected"
    second = retrain_if_due(collection(format_family()), rules, turns, 2, timed, datetime.now(timezone.utc))
    assert second == {"status": "skipped", "reason": "cooldown"}
    later = retrain_if_due(collection(format_family()), rules, turns, 3, timed, datetime.now(timezone.utc) + timedelta(hours=7))
    assert later["status"] == "rejected"  # the cooldown has passed: it tried again


def test_skipped_attempts_are_not_counted_toward_the_cooldown(lab):
    settings, rules, turns = lab
    retrain_if_due(collection(format_family(5)), rules, turns, 1, settings, NOW)
    assert turns.models() == [] and turns.last_model_attempt() is None


def test_old_versions_are_pruned_after_a_promotion(lab):
    settings, rules, turns = lab
    store = ModelStore(settings.model_dir)
    for _ in range(3):
        version = store.next_version()
        shutil.copytree(settings.model_dir, store.stage(version), dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("versions", "current", "*.md", "*.json"))
        store.commit(version)
    store.promote(3)
    retrain_if_due(collection(format_family()), rules, turns, 1, replace(settings, keep_versions=2), NOW)
    assert len(store.versions()) == 2 and store.current_version() == 4


# --- retiring rules the model has made redundant -----------------------------------------

def a_rule_with_examples(turns: TurnLog, rules: RuleStore, settings: WheelSettings, examples) -> None:
    rules.activate("f-redundant", r"%s\s*%s", timedelta(hours=1), 1)
    turns.remember_rule(1, "f-redundant", r"%s\s*%s", 3, 3, NOW + timedelta(hours=1),
                        [{"path": p, "query": q, "body": b} for p, q, b in examples])


def test_a_rule_is_retired_once_the_enforcing_model_catches_its_family(lab):
    settings, rules, turns = lab
    a_rule_with_examples(turns, rules, settings, format_family(8))
    result = retrain_if_due(collection(format_family()), rules, turns, 2, replace(settings, brain_mode="enforce"), NOW)
    assert result["status"] == "promoted" and result["rules_retired"] == ["f-redundant"]
    assert not rules.is_active("f-redundant")
    assert turns.live_rules() == []
    with closing(sqlite3.connect(settings.sqlite_path)) as conn:
        assert conn.execute("SELECT retired_reason FROM wheel_rules").fetchone()[0] == "model-catches-family"


def test_rules_stay_while_the_brain_only_watches(lab):
    """In shadow mode the model never blocks, so the rule is the only thing stopping that family."""
    settings, rules, turns = lab
    a_rule_with_examples(turns, rules, settings, format_family(8))
    result = retrain_if_due(collection(format_family()), rules, turns, 2, replace(settings, brain_mode="shadow"), NOW)
    assert result["status"] == "promoted" and result["rules_retired"] == []
    assert rules.is_active("f-redundant") and len(turns.live_rules()) == 1


def test_a_rule_whose_family_the_model_still_misses_is_kept(lab, monkeypatch):
    settings, rules, turns = lab
    a_rule_with_examples(turns, rules, settings, format_family(8))
    monkeypatch.setattr(wheel_models, "flagged", lambda bundle_, reqs: np.zeros(len(reqs), dtype=bool))  # still missed
    result = retrain_if_due(collection(format_family()), rules, turns, 2, replace(settings, brain_mode="enforce"), NOW)
    assert result["rules_retired"] == [] and rules.is_active("f-redundant")


def test_a_rule_without_stored_examples_is_never_retired(lab):
    settings, rules, turns = lab
    rules.activate("f-old", "x", timedelta(hours=1), 1)
    turns.remember_rule(1, "f-old", "x", 3, 3, NOW + timedelta(hours=1))  # as written before this feature
    result = retrain_if_due(collection(format_family()), rules, turns, 2, replace(settings, brain_mode="enforce"), NOW)
    assert result["rules_retired"] == [] and rules.is_active("f-old")


def test_nothing_is_retired_when_the_candidate_is_rejected(lab, monkeypatch):
    settings, rules, turns = lab
    a_rule_with_examples(turns, rules, settings, format_family(8))
    monkeypatch.setattr(wheel_models, "run_exam", lambda *a, **k: ExamResult(False, ["nothing-learned"], {}))
    retrain_if_due(collection(format_family()), rules, turns, 2, replace(settings, brain_mode="enforce"), NOW)
    assert rules.is_active("f-redundant")


# --- the audit trail and settings --------------------------------------------------------

def test_rule_examples_round_trip_and_survive_a_damaged_row(tmp_path):
    turns = TurnLog(str(tmp_path / "w.db"))
    turns.remember_rule(1, "f-a", "x", 3, 3, NOW, [{"path": "/p", "query": "q=1", "body": ""}])
    turns.remember_rule(2, "f-b", "y", 3, 3, NOW, [{"path": "/p", "query": "q=1", "body": ""}, {"path": "/p", "query": "q=2", "body": ""}])
    with closing(sqlite3.connect(tmp_path / "w.db")) as conn:
        conn.execute("UPDATE wheel_rules SET examples = 'not json' WHERE rule_id = 'f-a'")
        conn.commit()
    assert turns.rule_examples() == [("/p", "q=1", ""), ("/p", "q=2", "")]  # deduplicated, newest rule first


def test_an_older_database_is_upgraded_in_place(tmp_path):
    path = tmp_path / "w.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE wheel_rules (rule_id TEXT PRIMARY KEY, pattern TEXT NOT NULL, family_size INTEGER NOT NULL,"
                     " covers INTEGER NOT NULL, first_turn INTEGER NOT NULL, last_turn INTEGER NOT NULL, expires_at TEXT NOT NULL)")
        conn.execute("INSERT INTO wheel_rules VALUES ('f-old', 'x', 3, 3, 1, 1, '2026-01-01')")
        conn.commit()
    turns = TurnLog(str(path))
    assert [r["rule_id"] for r in turns.live_rules()] == ["f-old"] and turns.rule_examples() == []
    turns.remember_model(1, "rejected", None, {"a": 1}, ["why"])
    assert turns.models()[0]["status"] == "rejected" and turns.last_model_attempt() is not None


def test_re_activating_a_retired_rule_makes_it_live_again(tmp_path):
    turns = TurnLog(str(tmp_path / "w.db"))
    turns.remember_rule(1, "f-a", "x", 3, 3, NOW, [])
    turns.retire_rule("f-a", "model-catches-family")
    assert turns.live_rules() == []
    turns.remember_rule(2, "f-a", "x", 3, 3, NOW, [])
    assert [r["rule_id"] for r in turns.live_rules()] == ["f-a"]


@pytest.mark.parametrize("env", [
    {"WHEEL_MIN_RETRAIN_SAMPLES": "2"}, {"WHEEL_LEARN_WEIGHT": "0"}, {"WHEEL_KEEP_VERSIONS": "1"},
    {"WHEEL_EXAM_NORMAL_SIZE": "10"}, {"WHEEL_MAX_FPR_INCREASE": "0.5"}, {"WHEEL_MAX_RECALL_DROP": "0.9"},
    {"WHEEL_MIN_GAIN": "0"}, {"WHEEL_MIN_GAIN": "2"}, {"WHEEL_RETIRE_COVERAGE": "0"}, {"WHEEL_RETRAIN_COOLDOWN_HOURS": "-1"},
])
def test_unreasonable_exam_settings_are_refused(monkeypatch, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(ValueError):
        WheelSettings.from_env()


def test_settings_come_from_the_environment(monkeypatch):
    for key, value in {"WHEEL_RETRAIN": "off", "BRAIN_MODE": "ENFORCE", "MODEL_DIR": "/m", "WHEEL_LEARN_WEIGHT": "3",
                       "WHEEL_RETRAIN_COOLDOWN_HOURS": "2"}.items():
        monkeypatch.setenv(key, value)
    settings = WheelSettings.from_env()
    assert (settings.retrain, settings.brain_mode, settings.model_dir, settings.learn_weight) == (False, "enforce", "/m", 3)
    assert settings.retrain_cooldown == timedelta(hours=2)


def test_the_defaults_are_the_documented_ones(monkeypatch):
    for key in ("WHEEL_RETRAIN", "BRAIN_MODE", "MODEL_DIR", "WHEEL_LEARN_WEIGHT", "WHEEL_RETRAIN_COOLDOWN_HOURS"):
        monkeypatch.delenv(key, raising=False)
    settings = WheelSettings.from_env()
    assert (settings.retrain, settings.brain_mode, settings.learn_weight, settings.min_retrain_samples) == (True, "shadow", 1, 20)


# --- the command line --------------------------------------------------------------------

def test_models_lists_versions_and_attempts(lab, monkeypatch, capsys):
    from wheel.manage import main

    settings, rules, turns = lab
    retrain_if_due(collection(format_family()), rules, turns, 1, settings, NOW)
    monkeypatch.setenv("MODEL_DIR", settings.model_dir)
    monkeypatch.setenv("SQLITE_PATH", settings.sqlite_path)
    assert main(["models"]) == 0
    out = capsys.readouterr().out
    assert "in use: version 1" in out and "promoted" in out and "versions: 1" in out


def test_rollback_returns_to_the_original_models(lab, monkeypatch, capsys):
    from wheel.manage import main

    settings, rules, turns = lab
    retrain_if_due(collection(format_family()), rules, turns, 1, settings, NOW)
    monkeypatch.setenv("MODEL_DIR", settings.model_dir)
    monkeypatch.setenv("SQLITE_PATH", settings.sqlite_path)
    assert main(["rollback"]) == 0 and "the original models" in capsys.readouterr().out
    assert ModelStore(settings.model_dir).current_version() is None
    assert main(["rollback"]) == 1  # nothing further to go back to
    assert "already in use" in capsys.readouterr().err


def test_models_works_before_anything_was_ever_promoted(lab, monkeypatch, capsys):
    from wheel.manage import main

    settings, _, _ = lab
    monkeypatch.setenv("MODEL_DIR", settings.model_dir)
    monkeypatch.setenv("SQLITE_PATH", settings.sqlite_path)
    assert main(["models"]) == 0
    out = capsys.readouterr().out
    assert "the original models" in out and "no retraining attempts yet" in out


def test_a_turn_runs_the_retrain_and_reports_it(lab, monkeypatch):
    from wheel.run import run_turn

    settings, rules, turns = lab
    db = Path(settings.sqlite_path)
    from tests.test_wheel import Db  # the helper that writes confirmed samples with chosen timestamps
    scratch = Db(db)
    for i, (path, query, body) in enumerate(format_family()):
        scratch.sample("s1", path, query, body, reason="unusual")
    scratch.signal("s1", "decoy:trap", "trap-hit")
    summary = run_turn(replace(settings, window=timedelta(days=3650), visit=timedelta(days=3650)), store=rules)
    assert summary["model"]["status"] == "promoted"
    assert ModelStore(settings.model_dir).current_version() == 1


def test_a_failing_retrain_does_not_fail_the_turn(lab, monkeypatch):
    from tests.test_wheel import Db
    from wheel.run import run_turn

    settings, rules, turns = lab
    scratch = Db(Path(settings.sqlite_path))
    scratch.sample("s1", SEARCH, "q=' or 1=1", "")
    scratch.signal("s1", "decoy:trap", "trap-hit")
    monkeypatch.setattr(wheel_models, "_attempt", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    summary = run_turn(replace(settings, window=timedelta(days=3650), visit=timedelta(days=3650)), store=rules)
    assert summary["model"]["status"] == "failed" and "boom" in summary["model"]["error"]
    with closing(sqlite3.connect(settings.sqlite_path)) as conn:
        assert conn.execute("SELECT status FROM wheel_turns ORDER BY id DESC LIMIT 1").fetchone()[0] != "failed"
