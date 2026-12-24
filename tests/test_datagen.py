"""Tests for the synthetic dataset generator."""

import pytest

from brain import datagen
from brain.eyes import request_text


@pytest.fixture(scope="module")
def samples():
    return datagen.generate(seed=7, scale=0.4)


def test_same_seed_gives_same_data():
    first = datagen.generate(seed=1, scale=0.05)
    assert first == datagen.generate(seed=1, scale=0.05)
    assert first != datagen.generate(seed=2, scale=0.05)


def test_splits_and_labels(samples):
    assert {s.split for s in samples} == {"train", "test", "holdout"}
    for sample in samples:
        assert sample.label in (0, 1)
        assert (sample.family == "benign") == (sample.label == 0)


def test_held_out_templates_never_leak_into_training(samples):
    held_out = {template for _, template in datagen.HOLDOUT_TEMPLATES}
    for sample in samples:
        if sample.label == 1 and sample.split in ("train", "test"):
            assert sample.template not in held_out
        if sample.label == 1 and sample.split == "holdout":
            assert sample.template in held_out


def test_no_request_carries_both_labels(samples):
    attacks = {(s.path, s.query, s.body) for s in samples if s.label == 1}
    normal = {(s.path, s.query, s.body) for s in samples if s.label == 0}
    assert not attacks & normal


def test_normal_traffic_uses_the_same_parameter_names_as_attacks(samples):
    """If only attacks used 'file=' or 'redirect=', a model could learn the name, not the payload."""
    normal_keys = {part.split("=")[0] for s in samples if s.label == 0 for part in s.query.split("&")}
    assert set(datagen.PARAMS) <= normal_keys


def test_hard_negatives_are_present(samples):
    texts = [request_text(s.path, s.query, s.body) for s in samples if s.label == 0]
    assert any("select your size" in t for t in texts)
    assert any("o'brien" in t for t in texts)


def test_attacks_use_evasion_encodings(samples):
    queries = [s.query for s in samples if s.label == 1]
    assert any("%25" in q for q in queries)  # double-encoded
    assert any("%3C" in q.upper() for q in queries)  # percent-encoded markup


def test_csv_round_trip(samples, tmp_path):
    path = tmp_path / "data.csv"
    datagen.write_csv(samples[:200], path)
    assert datagen.read_csv(path) == samples[:200]
