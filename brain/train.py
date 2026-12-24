"""Train and compare the Brain's models (run offline, never inside the Gate).

Two pattern models are trained and compared:
  A. TF-IDF on character n-grams + Logistic Regression  (reads normalised text)
  B. Random Forest on the numeric Eyes features
plus an Isolation Forest anomaly detector trained on normal traffic only.
The better pattern model, the anomaly detector and a comparison report are
written to ``--out`` (default ``data/models``, which is never committed).

Run:  python -m brain.train --data data/train/dataset.csv
"""

import argparse
import io
import json
import time
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import make_pipeline

from brain.datagen import Sample, read_csv
from brain.eyes import FEATURE_NAMES, request_features, request_text

warnings.filterwarnings("ignore", message="Unknown solver options")  # harmless scipy/sklearn noise

TARGET_FPR = 0.005  # block threshold: at most 0.5% of normal test requests flagged
MAX_LATENCY_MS = 3.0  # a pattern model slower than this is too costly on every request
ANOMALY_QUANTILE = 0.995  # anomaly threshold: flag the 0.5% most unusual normal requests


@dataclass(frozen=True)
class Split:
    """One data split, prepared for both models."""

    texts: list[str]
    features: np.ndarray
    labels: np.ndarray
    families: list[str]
    templates: list[str]


def prepare(samples: list[Sample], split: str) -> Split:
    chosen = [s for s in samples if s.split == split]
    return Split(
        texts=[request_text(s.path, s.query, s.body) for s in chosen],
        features=np.array([request_features(s.path, s.query, s.body) for s in chosen]),
        labels=np.array([s.label for s in chosen]),
        families=[s.family for s in chosen],
        templates=[s.template for s in chosen],
    )


def model_a(seed: int, fast: bool) -> Any:
    """TF-IDF character n-grams + Logistic Regression."""
    return make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=2, sublinear_tf=True,
                        max_features=20_000 if fast else 150_000),
        LogisticRegression(C=10.0, max_iter=1000, class_weight="balanced", random_state=seed),
    )


def model_b(seed: int, fast: bool) -> Any:
    """Random Forest on numeric features."""
    return RandomForestClassifier(n_estimators=30 if fast else 300, min_samples_leaf=2,
                                  class_weight="balanced", n_jobs=-1, random_state=seed)


def calibrate_threshold(benign_scores: np.ndarray, target_fpr: float = TARGET_FPR) -> float:
    """Lowest threshold that flags at most ``target_fpr`` of normal requests."""
    return float(np.nextafter(np.quantile(benign_scores, 1 - target_fpr), np.inf))


def evaluate(labels: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, float]:
    flagged = scores >= threshold
    tp = int(np.sum(flagged & (labels == 1)))
    fp = int(np.sum(flagged & (labels == 0)))
    fn = int(np.sum(~flagged & (labels == 1)))
    tn = int(np.sum(~flagged & (labels == 0)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "auc": round(float(roc_auc_score(labels, scores)), 4),
    }


def flag_rate_by(groups: list[str], labels: np.ndarray, scores: np.ndarray,
                 threshold: float, label: int) -> dict[str, float]:
    """Share of requests with ``label`` that get flagged, per group (family or traffic type)."""
    result = {}
    for group in sorted({g for g, y in zip(groups, labels) if y == label}):
        mask = np.array([g == group for g in groups]) & (labels == label)
        result[group] = round(float(np.mean(scores[mask] >= threshold)), 4)
    return result


def pick_winner(models: dict[str, dict[str, Any]]) -> str:
    """Best held-out recall among models within the latency budget (else the fastest)."""
    affordable = {n: m for n, m in models.items() if m["latency_ms"] <= MAX_LATENCY_MS}
    if not affordable:
        return min(models, key=lambda n: models[n]["latency_ms"])
    return max(affordable, key=lambda n: (affordable[n]["holdout"]["recall"], affordable[n]["holdout"]["auc"]))


def size_kb(obj: Any) -> float:
    buffer = io.BytesIO()
    joblib.dump(obj, buffer, compress=3)
    return round(buffer.getbuffer().nbytes / 1024, 1)


def latency_ms(predict_one: Callable[[int], Any], runs: int = 200) -> float:
    """Average time to score one request from raw text, in milliseconds."""
    started = time.perf_counter()
    for index in range(runs):
        predict_one(index)
    return round((time.perf_counter() - started) / runs * 1000, 3)


def train(data: Path, out: Path, seed: int = 42, fast: bool = False) -> dict[str, Any]:
    """Train everything, write the model files and report, and return the report."""
    samples = read_csv(data)
    train_s, test_s, hold_s = (prepare(samples, name) for name in ("train", "test", "holdout"))
    raw = [s for s in samples if s.split == "test"]  # raw parts, for latency timing

    a, b = model_a(seed, fast), model_b(seed, fast)
    a.fit(train_s.texts, train_s.labels)
    b.fit(train_s.features, train_s.labels)
    b.set_params(n_jobs=1)  # the Gate scores one request at a time; threads only add overhead

    candidates = {
        "tfidf-logreg": (a, lambda m, s: m.predict_proba(s.texts)[:, 1],
                         lambda i: a.predict_proba([request_text(raw[i].path, raw[i].query, raw[i].body)])),
        "random-forest": (b, lambda m, s: m.predict_proba(s.features)[:, 1],
                          lambda i: b.predict_proba([request_features(raw[i].path, raw[i].query, raw[i].body)])),
    }
    report: dict[str, Any] = {"models": {}}
    for name, (model, score, predict_one) in candidates.items():
        test_scores, hold_scores = score(model, test_s), score(model, hold_s)
        threshold = calibrate_threshold(test_scores[test_s.labels == 0])
        report["models"][name] = {
            "block_threshold": round(threshold, 4),
            "test": evaluate(test_s.labels, test_scores, threshold),
            "holdout": evaluate(hold_s.labels, hold_scores, threshold),
            "holdout_recall_by_family": flag_rate_by(hold_s.families, hold_s.labels, hold_scores, threshold, 1),
            "holdout_false_positives_by_traffic": flag_rate_by(hold_s.templates, hold_s.labels, hold_scores, threshold, 0),
            "latency_ms": latency_ms(predict_one),
            "size_kb": size_kb(model),
        }

    report["winner"] = winner = pick_winner(report["models"])

    benign_train = train_s.features[train_s.labels == 0]
    forest = IsolationForest(n_estimators=100, random_state=seed, n_jobs=1).fit(benign_train)
    anomaly = lambda feats: -forest.score_samples(feats)  # higher = more unusual
    anomaly_threshold = float(np.quantile(anomaly(benign_train), ANOMALY_QUANTILE))
    report["anomaly"] = {
        "threshold": round(anomaly_threshold, 4),
        "flagged_normal_test": round(float(np.mean(anomaly(test_s.features[test_s.labels == 0]) >= anomaly_threshold)), 4),
        "flagged_attacks_test": round(float(np.mean(anomaly(test_s.features[test_s.labels == 1]) >= anomaly_threshold)), 4),
        "flagged_attacks_holdout": round(float(np.mean(anomaly(hold_s.features[hold_s.labels == 1]) >= anomaly_threshold)), 4),
    }

    report["meta"] = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sklearn": sklearn.__version__,
        "seed": seed,
        "rows": {"train": len(train_s.labels), "test": len(test_s.labels), "holdout": len(hold_s.labels)},
        "feature_names": list(FEATURE_NAMES),
        "target_fpr": TARGET_FPR,
    }

    out.mkdir(parents=True, exist_ok=True)
    chosen_model, _, _ = candidates[winner]
    joblib.dump({"kind": winner, "model": chosen_model,
                 "block_threshold": report["models"][winner]["block_threshold"]}, out / "pattern.joblib", compress=3)
    joblib.dump({"model": forest, "threshold": anomaly_threshold}, out / "anomaly.joblib", compress=3)
    (out / "report.json").write_text(json.dumps(report, indent=2))
    (out / "comparison.md").write_text(render_markdown(report))
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines = ["# Model comparison", "",
             f"Block thresholds are set on the test split so that at most {TARGET_FPR:.1%} of normal "
             "requests are flagged. `test` reuses the training templates, so it flatters the models: "
             "trust `holdout`, which uses attack templates never seen in training. The saved model is the "
             f"one with the best holdout recall that scores a request in under {MAX_LATENCY_MS:g} ms.", "",
             "| model | split | precision | recall | F1 | false-positive rate | AUC |", "|---|---|---|---|---|---|---|"]
    for name, data in report["models"].items():
        for split in ("test", "holdout"):
            m = data[split]
            lines.append(f"| {name} | {split} | {m['precision']} | {m['recall']} | {m['f1']} | "
                         f"{m['false_positive_rate']} | {m['auc']} |")
    lines += ["", "| model | latency (ms/request) | size (KB) | holdout recall by family |", "|---|---|---|---|"]
    for name, data in report["models"].items():
        families = ", ".join(f"{k} {v}" for k, v in data["holdout_recall_by_family"].items())
        lines.append(f"| {name} | {data['latency_ms']} | {data['size_kb']} | {families} |")
    lines += ["", "False positives on held-out normal traffic, by traffic type:", ""]
    for name, data in report["models"].items():
        rates = ", ".join(f"{k} {v}" for k, v in data["holdout_false_positives_by_traffic"].items())
        lines.append(f"- {name}: {rates}")
    anomaly = report["anomaly"]
    lines += ["", f"**Winner (saved as the pattern model):** `{report['winner']}`", "",
              "**Anomaly detector (Isolation Forest, trained on normal traffic only):** "
              f"flags {anomaly['flagged_normal_test']:.1%} of normal test requests, "
              f"{anomaly['flagged_attacks_test']:.1%} of test attacks and "
              f"{anomaly['flagged_attacks_holdout']:.1%} of held-out attacks.", "",
              "_Data is synthetic, so real-world numbers will be lower._"]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and compare the Brain's models.")
    parser.add_argument("--data", type=Path, default=Path("data/train/dataset.csv"))
    parser.add_argument("--out", type=Path, default=Path("data/models"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--fast", action="store_true", help="smaller models, for quick checks")
    args = parser.parse_args()
    report = train(args.data, args.out, args.seed, args.fast)
    print((args.out / "comparison.md").read_text())


if __name__ == "__main__":
    main()
