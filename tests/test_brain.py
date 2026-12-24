"""Tests for the Brain: loading models, verdicts, and failing safe."""

import logging

import pytest

from brain.brain import Brain

ATTACK = ("/rest/products/search", "q=1 OR 1=1", "")  # no quote, so the fixed rules miss it
NORMAL = ("/rest/products/search", "q=apple juice", "")


def test_no_model_folder_means_rules_only(tmp_path):
    brain = Brain.load(tmp_path / "missing")
    assert not brain.loaded
    assert brain.assess(*ATTACK).verdict == "normal"


def test_corrupt_model_file_is_skipped_not_fatal(tmp_path, caplog):
    (tmp_path / "pattern.joblib").write_bytes(b"this is not a model")
    with caplog.at_level(logging.WARNING, logger="gate.brain"):
        brain = Brain.load(tmp_path)
    assert not brain.loaded
    assert "could not load pattern.joblib" in caplog.text


def test_loaded_models_separate_attack_from_normal(trained):
    brain = Brain.load(trained[0])
    assert brain.loaded
    attack, normal = brain.assess(*ATTACK), brain.assess(*NORMAL)
    assert attack.verdict == "attack" and attack.score > normal.score
    assert normal.verdict == "normal"


def test_threshold_overrides_win_over_saved_ones(trained):
    never_blocks = Brain.load(trained[0], block_threshold=1.1)
    assert never_blocks.assess(*ATTACK).verdict != "attack"
    always_blocks = Brain.load(trained[0], block_threshold=0.0)
    assert always_blocks.assess(*NORMAL).verdict == "attack"


def test_unusual_request_is_flagged_by_the_anomaly_detector(trained):
    brain = Brain.load(trained[0], block_threshold=1.1)  # keep the pattern model out of it
    odd = ("/x", "q=" + "%25" * 40 + "AAAA" * 30, "")
    result = brain.assess(*odd)
    assert result.verdict == "unusual" and result.anomaly is not None


def test_huge_inputs_are_truncated_and_still_scored(trained):
    brain = Brain.load(trained[0])
    result = brain.assess("/x", "q=" + "a" * 5_000_000, "")
    assert result.verdict in ("normal", "unusual", "attack")


def test_plain_paths_are_never_unusual(trained):
    """Isolation Forests flag tight clusters like '/'; a bare path has nothing to be unusual about."""
    brain = Brain.load(trained[0], block_threshold=1.1, anomaly_threshold=-1.0)  # would flag everything
    assert brain.assess("/", "", "").verdict == "normal"
    assert brain.assess("/rest/user/whoami", "", "").verdict == "normal"
    assert brain.assess("/", "q=apple", "").verdict == "unusual"  # with input, the detector runs
    assert brain.assess("/x%00/<script>", "", "").verdict == "unusual"  # odd characters in the path
