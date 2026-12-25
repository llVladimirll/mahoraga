"""Hot-swapping models: the Brain picks up a promoted version without a restart, and never loses a working model."""

import os
import shutil
import threading
import time
from pathlib import Path

import joblib
import pytest

from brain.brain import CURRENT, Brain, models_folder
from tests.test_brain_gate import ATTACK_URL, settings  # noqa: F401  (fixture)

ATTACK = ("/rest/products/search", "q=1%20OR%201%3D1", "")  # scored by the pattern model, not by a fixed rule
BENIGN = ("/rest/products/search", "q=apple", "")


@pytest.fixture
def models(trained, tmp_path) -> Path:
    """A model folder of its own (flat files, as `python -m brain.train` writes them)."""
    folder = tmp_path / "models"
    shutil.copytree(trained[0], folder)
    return folder


def make_version(source: Path, destination: Path, *, block_threshold: float | None = None, keep_anomaly: bool = True) -> Path:
    """Copy the model files into a new version folder, optionally changing the pattern model's saved threshold."""
    destination.mkdir(parents=True)
    bundle = joblib.load(source / "pattern.joblib")
    if block_threshold is not None:
        bundle["block_threshold"] = block_threshold
    joblib.dump(bundle, destination / "pattern.joblib")
    if keep_anomaly:
        shutil.copy(source / "anomaly.joblib", destination / "anomaly.joblib")
    return destination


def point_current_at(model_dir: Path, version: Path) -> None:
    """Switch ``current`` atomically, the way a promotion does."""
    link = model_dir / f"{CURRENT}.tmp"
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(version.relative_to(model_dir))
    os.replace(link, model_dir / CURRENT)


def touch_later(path: Path) -> None:
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))


# --- where models are read from ----------------------------------------------------------

def test_flat_files_are_used_when_nothing_was_promoted(models):
    assert models_folder(models) == models


def test_a_promoted_version_is_preferred_over_the_flat_files(models):
    version = make_version(models, models / "versions" / "1", block_threshold=0.123)
    point_current_at(models, version)
    assert models_folder(models) == models / CURRENT
    assert Brain.load(models)._models.block == pytest.approx(0.123)


def test_a_current_folder_without_a_pattern_model_is_ignored(models):
    (models / CURRENT).mkdir()
    assert models_folder(models) == models


# --- swapping ----------------------------------------------------------------------------

def test_nothing_changes_when_the_files_have_not_changed(models):
    brain = Brain.load(models)
    assert brain.reload_if_changed() is False and brain.reload_if_changed() is False


def test_a_brain_that_was_not_loaded_from_disk_never_reloads():
    assert Brain().reload_if_changed() is False


def test_a_promoted_model_replaces_the_one_in_use_without_a_restart(models):
    brain = Brain.load(models)
    before = brain._models.block
    version = make_version(models, models / "versions" / "1", block_threshold=0.999999)  # nothing reaches this
    point_current_at(models, version)
    assert brain.reload_if_changed() is True
    assert brain._models.block == pytest.approx(0.999999) != before
    assert brain.assess(*ATTACK).verdict != "attack"  # the new, stricter threshold is what scores now


def test_rolling_back_swaps_the_old_model_back_in(models):
    brain = Brain.load(models)
    first = make_version(models, models / "versions" / "1", block_threshold=0.5)
    second = make_version(models, models / "versions" / "2", block_threshold=0.9)
    point_current_at(models, first)
    assert brain.reload_if_changed() and brain._models.block == pytest.approx(0.5)
    point_current_at(models, second)
    assert brain.reload_if_changed() and brain._models.block == pytest.approx(0.9)
    point_current_at(models, first)
    assert brain.reload_if_changed() and brain._models.block == pytest.approx(0.5)


def test_an_operator_threshold_override_survives_a_reload(models):
    brain = Brain.load(models, block_threshold=0.42)
    point_current_at(models, make_version(models, models / "versions" / "1", block_threshold=0.99))
    brain.reload_if_changed()
    assert brain._models.block == pytest.approx(0.42)


def test_a_broken_new_model_never_replaces_a_working_one(models, caplog):
    brain = Brain.load(models)
    working = brain._models
    bad = models / "versions" / "1"
    bad.mkdir(parents=True)
    (bad / "pattern.joblib").write_bytes(b"this is not a model")
    shutil.copy(models / "anomaly.joblib", bad / "anomaly.joblib")
    point_current_at(models, bad)
    assert brain.reload_if_changed() is False
    assert brain._models is working and brain.loaded
    assert "keeping the one in use" in caplog.text
    assert brain.reload_if_changed() is False  # and it does not retry the same broken files forever


def test_a_new_version_without_an_anomaly_model_keeps_the_one_in_use(models):
    brain = Brain.load(models)
    anomaly = brain._models.anomaly
    point_current_at(models, make_version(models, models / "versions" / "1", block_threshold=0.5, keep_anomaly=False))
    assert brain.reload_if_changed() is True
    assert brain._models.anomaly is anomaly and brain._models.block == pytest.approx(0.5)


def test_rewriting_the_same_folder_in_place_is_noticed_too(models):
    brain = Brain.load(models)
    bundle = joblib.load(models / "pattern.joblib")
    bundle["block_threshold"] = 0.777
    joblib.dump(bundle, models / "pattern.joblib")
    touch_later(models / "pattern.joblib")
    assert brain.reload_if_changed() is True and brain._models.block == pytest.approx(0.777)


def test_scoring_stays_consistent_while_models_are_swapped_under_it(models):
    """Every call sees one whole set of models, never a mix, and nothing raises."""
    brain = Brain.load(models)
    versions = [make_version(models, models / "versions" / str(n), block_threshold=t) for n, t in ((1, 0.2), (2, 0.9))]
    errors: list[Exception] = []
    stop = threading.Event()

    def score() -> None:
        while not stop.is_set():
            try:
                assert brain.assess(*ATTACK).verdict in ("attack", "normal", "unusual")
                assert brain.assess(*BENIGN).verdict in ("attack", "normal", "unusual")
                time.sleep(0.002)  # yield, so swaps interleave with scoring instead of fighting for the interpreter
            except Exception as error:  # noqa: BLE001
                errors.append(error)
                return

    workers = [threading.Thread(target=score) for _ in range(3)]
    for worker in workers:
        worker.start()
    for round_number in range(6):
        point_current_at(models, versions[round_number % 2])
        brain.reload_if_changed()
    stop.set()
    for worker in workers:
        worker.join(timeout=10)
    assert errors == []


# --- the Gate swaps models while serving traffic -----------------------------------------

def test_the_gate_uses_a_newly_promoted_model_without_a_restart(settings, models):
    from dataclasses import replace

    import httpx
    from fakeredis import FakeAsyncRedis
    from fastapi.testclient import TestClient

    from gate.main import create_app

    config = replace(settings, model_dir=str(models), brain_mode="enforce", model_reload_seconds=0.02)
    brain = Brain.load(models)
    app = create_app(config, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="app")),
                     redis=FakeAsyncRedis(), brain=brain)
    strict = make_version(models, models / "versions" / "1", block_threshold=0.999999)
    with TestClient(app) as client:
        assert client.get(ATTACK_URL).status_code == 403  # the model in use blocks it
        point_current_at(models, strict)
        time.sleep(0.05)
        assert client.get(ATTACK_URL).status_code == 200  # a stricter promoted model no longer does
        os.replace(models / CURRENT, models / "gone")  # roll back to the flat files, as `wheel.manage rollback` does
        time.sleep(0.05)
        assert client.get(ATTACK_URL).status_code == 403


def test_the_gate_keeps_working_if_checking_for_models_fails(settings, models, monkeypatch):
    from dataclasses import replace

    import httpx
    from fakeredis import FakeAsyncRedis
    from fastapi.testclient import TestClient

    from gate.main import create_app

    brain = Brain.load(models)
    monkeypatch.setattr(brain, "reload_if_changed", lambda: (_ for _ in ()).throw(OSError("disk went away")))
    config = replace(settings, model_dir=str(models), brain_mode="enforce", model_reload_seconds=0.01)
    app = create_app(config, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="app")),
                     redis=FakeAsyncRedis(), brain=brain)
    with TestClient(app) as client:
        time.sleep(0.03)
        assert client.get(ATTACK_URL).status_code == 403  # the models in use still score
        assert client.get("/rest/products/search?q=apple").status_code == 200


def test_hot_reloading_can_be_switched_off(settings, models):
    from dataclasses import replace

    import httpx
    from fakeredis import FakeAsyncRedis
    from fastapi.testclient import TestClient

    from gate.main import create_app

    config = replace(settings, model_dir=str(models), brain_mode="enforce", model_reload_seconds=0)
    app = create_app(config, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="app")),
                     redis=FakeAsyncRedis(), brain=Brain.load(models))
    with TestClient(app) as client:
        assert client.get(ATTACK_URL).status_code == 403
        point_current_at(models, make_version(models, models / "versions" / "1", block_threshold=0.999999))
        time.sleep(0.05)
        assert client.get(ATTACK_URL).status_code == 403  # still the old model: reloading is off
