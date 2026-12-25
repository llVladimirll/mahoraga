"""Train a candidate model: the generated training data plus what the Wheel has confirmed.

The candidate is the same kind of model as the one in use, so the exam compares like with like.
Confirmed attack samples are repeated ``learn_weight`` times, because a handful of real examples
would otherwise be lost among thousands of generated ones. The anomaly detector learns only from
normal traffic, so it is copied unchanged.
"""

import hashlib
import shutil
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from brain import datagen, train
from brain.brain import KINDS
from brain.eyes import request_features, request_text
from scripts.eval_corpus import Request
from wheel.config import WheelSettings

HOLDOUT_ONE_IN = 4  # a quarter of the confirmed samples are kept out of training, for the exam


def load_bundle(folder: Path) -> dict[str, Any] | None:
    """The pattern model saved in ``folder``, or None if there is none or it is unusable."""
    try:
        bundle = joblib.load(folder / "pattern.joblib")
        if all(key in bundle for key in ("kind", "model", "block_threshold")) and bundle["kind"] in KINDS:
            return bundle
    except Exception:  # a missing or corrupt model means "no baseline", never a crash
        pass
    return None


def split_holdout(requests: list[Request]) -> tuple[list[Request], list[Request]]:
    """Split confirmed samples into (training, held out), by a hash of the content.

    Splitting by content means a sample is on the same side every turn: a held-out sample can never
    leak into training later, and the exam stays honest.
    """
    training: list[Request] = []
    held_out: list[Request] = []
    for request in requests:
        digest = hashlib.blake2b("\x00".join(request).encode(), digest_size=4).digest()
        (held_out if int.from_bytes(digest, "big") % HOLDOUT_ONE_IN == 0 else training).append(request)
    return training, held_out


def load_base(settings: WheelSettings) -> list[datagen.Sample]:
    """The generated training data: the file if it exists, otherwise built in memory."""
    path = Path(settings.train_data)
    return datagen.read_csv(path) if path.exists() else datagen.generate(seed=settings.train_seed)


def fit(kind: str, base: list[datagen.Sample], learned: list[Request], settings: WheelSettings) -> dict[str, Any]:
    """Fit a model of ``kind`` on the base data plus ``learned`` attacks, and calibrate its block threshold."""
    extra = [datagen.Sample(path, query, body, 1, "learned", "learned", "train")
             for path, query, body in learned for _ in range(settings.learn_weight)]
    training = [s for s in base if s.split == "train"] + extra
    calibration = [s for s in base if s.split == "test" and s.label == 0]

    if kind == "tfidf-logreg":
        model = train.model_a(settings.train_seed, settings.train_fast)
        encode = lambda items: [request_text(s.path, s.query, s.body) for s in items]  # noqa: E731
    else:
        model = train.model_b(settings.train_seed, settings.train_fast)
        encode = lambda items: np.array([request_features(s.path, s.query, s.body) for s in items])  # noqa: E731
    model.fit(encode(training), np.array([s.label for s in training]))
    if kind != "tfidf-logreg":
        model.set_params(n_jobs=1)  # the Gate scores one request at a time

    benign_scores = model.predict_proba(encode(calibration))[:, 1]
    threshold = train.calibrate_threshold(benign_scores)
    return {"kind": kind, "model": model, "block_threshold": round(float(threshold), 4)}


def write_candidate(bundle: dict[str, Any], baseline_dir: Path, destination: Path) -> None:
    """Write a complete candidate folder: the new pattern model and the unchanged anomaly model."""
    joblib.dump(bundle, destination / "pattern.joblib", compress=3)
    anomaly = baseline_dir / "anomaly.joblib"
    if anomaly.exists():
        shutil.copy(anomaly, destination / "anomaly.joblib")
