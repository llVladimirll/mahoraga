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


def test_generated_data_does_not_depend_on_the_clock(monkeypatch):
    """Faker's *_this_decade helpers read the clock, which made the same seed give different timestamps."""
    import faker.providers.date_time as faker_time

    first = datagen.generate(seed=1, scale=0.05)
    real = faker_time.datetime

    class _Same(type):  # makes the stand-in look like the real class to isinstance() checks
        def __instancecheck__(cls, obj):
            return isinstance(obj, real)

        def __getattr__(cls, name):
            return getattr(real, name)

    class Later(metaclass=_Same):
        def __new__(cls, *args, **kwargs):
            return real(*args, **kwargs)

        @staticmethod
        def now(tz=None):  # a different "now": anything relative to the clock changes with it
            return real(2031, 5, 5, 5, 5, 5, 555555, tzinfo=tz)

    monkeypatch.setattr(faker_time, "datetime", Later)
    assert datagen.generate(seed=1, scale=0.05) == first


def test_splits_and_labels(samples):
    assert {s.split for s in samples} == {"train", "test", "holdout"}
    for sample in samples:
        assert sample.label in (0, 1)
        assert (sample.family == "benign") == (sample.label == 0)


def test_held_out_templates_never_leak_into_training(samples):
    for sample in samples:
        if sample.label == 0:
            continue
        held_out = (sample.family, sample.template) in datagen.HOLDOUT_TEMPLATES
        assert held_out == (sample.split == "holdout")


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


def test_training_data_never_contains_the_evaluation_inputs():
    """The odd-but-harmless corpus in scripts/eval_corpus.py measures false positives, so it has to stay unseen.
    If a generated normal request equalled one of its inputs, that number would measure memory, not judgement."""
    import json
    from urllib.parse import parse_qsl, unquote_plus

    from scripts.eval_corpus import BENIGN_ODD

    def norm(text: str) -> str:
        return " ".join(unquote_plus(text).lower().split())

    held_out = {norm(text) for text in BENIGN_ODD}
    seen = set()
    for sample in datagen.generate(seed=3, scale=0.5):
        if sample.label == 1:
            continue
        seen.add(norm(sample.query))
        seen.update(norm(value) for _, value in parse_qsl(sample.query))
        for field in (sample.body,):
            try:
                seen.update(norm(str(v)) for v in json.loads(field).values())
            except (ValueError, AttributeError):
                seen.add(norm(field))
    assert not (held_out & seen), sorted(held_out & seen)
