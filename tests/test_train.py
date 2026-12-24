"""Tests for training, calibration and the saved model files."""

import json

import joblib
import numpy as np
import pytest

from brain import datagen, train
from brain.eyes import request_features, request_text


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    folder = tmp_path_factory.mktemp("model")
    data = folder / "dataset.csv"
    datagen.write_csv(datagen.generate(seed=3, scale=0.25), data)
    report = train.train(data, folder / "models", seed=3, fast=True)
    return folder / "models", report


def test_files_are_written(trained):
    out, _ = trained
    for name in ("pattern.joblib", "anomaly.joblib", "report.json", "comparison.md"):
        assert (out / name).exists()
    assert json.loads((out / "report.json").read_text())["winner"] in ("tfidf-logreg", "random-forest")


def test_both_models_are_compared(trained):
    _, report = trained
    assert set(report["models"]) == {"tfidf-logreg", "random-forest"}
    for data in report["models"].values():
        assert {"test", "holdout", "latency_ms", "size_kb", "block_threshold"} <= data.keys()
        assert data["holdout"]["recall"] > 0.5  # far better than chance even on unseen templates


def test_saved_model_separates_obvious_cases(trained):
    out, _ = trained
    bundle = joblib.load(out / "pattern.joblib")
    attack = ("/rest/products/search", "q=1' UNION SELECT password FROM users--", "")
    normal = ("/rest/products/search", "q=apple juice", "")
    if bundle["kind"] == "tfidf-logreg":
        score = lambda r: bundle["model"].predict_proba([request_text(*r)])[0, 1]
    else:
        score = lambda r: bundle["model"].predict_proba([request_features(*r)])[0, 1]
    assert score(attack) >= bundle["block_threshold"] > score(normal)


def test_anomaly_detector_flags_odd_requests_more_than_normal_ones(trained):
    out, _ = trained
    bundle = joblib.load(out / "anomaly.joblib")
    score = lambda r: -bundle["model"].score_samples([request_features(*r)])[0]
    odd = ("/x", "q=" + "%25" * 40 + "<script>" * 10, "")
    assert score(odd) > score(("/rest/products/search", "q=apple", ""))


def test_calibrated_threshold_respects_the_false_positive_target():
    rng = np.random.default_rng(0)
    benign = rng.random(10_000)
    threshold = train.calibrate_threshold(benign, target_fpr=0.01)
    assert np.mean(benign >= threshold) <= 0.01


def test_evaluate_on_known_scores():
    labels = np.array([1, 1, 0, 0])
    metrics = train.evaluate(labels, np.array([0.9, 0.4, 0.6, 0.1]), threshold=0.5)
    assert metrics["precision"] == 0.5 and metrics["recall"] == 0.5
    assert metrics["false_positive_rate"] == 0.5


def test_flag_rate_by_group():
    groups = ["a", "a", "b", "b"]
    labels = np.array([1, 1, 1, 1])
    rates = train.flag_rate_by(groups, labels, np.array([0.9, 0.1, 0.9, 0.9]), 0.5, label=1)
    assert rates == {"a": 0.5, "b": 1.0}
