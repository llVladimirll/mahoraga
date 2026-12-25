"""The promotion exam: a retrained model replaces the one in use only if it is clearly no worse.

A candidate is compared with the model currently in use (the baseline), each judged by its own
saved block threshold, on four things:

1. **Normal traffic.** Generated normal requests it has never seen: its false-positive rate may
   rise by at most ``max_fpr_increase``.
2. **Odd-but-harmless and real input.** Unusual-looking harmless text and real, decoyed-but-never-confirmed
   requests: at most ``max_extra_odd_flags`` more of them may be flagged than the baseline flags.
3. **Old-attack replay.** The hand-written known, added and unseen payloads plus attacks learned in
   earlier turns: recall may drop by at most ``max_recall_drop``.
4. **Something learned.** Confirmed attack samples that were held out of training: recall on them must
   rise by at least ``min_gain``. A candidate that learned nothing is not worth a swap.

The exam only reads. Nothing here touches the live model.
"""

import random
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from faker import Faker

from brain import datagen
from brain.eyes import request_features, request_text
from scripts.eval_corpus import (
    ADDED, KNOWN, UNSEEN, Request, as_requests, attack_requests, odd_normal_requests,
)
from wheel.config import WheelSettings

EXAM_SEED = 11  # fixed and different from the training and rule-safety seeds, so the exam is never trained on


@dataclass(frozen=True)
class Corpora:
    """Everything a candidate is examined on."""

    normal: list[Request]  # generated normal traffic
    odd_and_real: list[Request]  # odd-but-harmless input and real innocent requests
    old_attacks: list[Request]  # hand-written payloads and attacks learned earlier
    learned_holdout: list[Request]  # confirmed attack samples kept out of training


@dataclass(frozen=True)
class ExamResult:
    passed: bool
    failures: list[str]
    metrics: dict[str, float] = field(default_factory=dict)


def synthetic_normal(size: int) -> list[Request]:
    """Generated normal requests. The same ones every time, so exam results are comparable between turns."""
    rng = random.Random(EXAM_SEED)
    fakes = [Faker(locale) for locale in datagen.LOCALES]
    for index, fake in enumerate(fakes):
        fake.seed_instance(EXAM_SEED + index * 1000)
    made = (datagen.make_benign(rng, fakes, "exam") for _ in range(size))
    return [(s.path, s.query, s.body) for s in made]


def handwritten_attacks() -> list[Request]:
    """The hand-written corpora: known, added and unseen families."""
    return [r for corpus in (KNOWN, ADDED, UNSEEN) for r in as_requests(attack_requests(corpus))]


def handwritten_odd() -> list[Request]:
    return as_requests(odd_normal_requests())


def scores(bundle: dict[str, Any], requests: list[Request]) -> np.ndarray:
    """The model's attack probability for each request."""
    if not requests:
        return np.array([])
    model = bundle["model"]
    if bundle["kind"] == "tfidf-logreg":
        return model.predict_proba([request_text(*r) for r in requests])[:, 1]
    return model.predict_proba(np.array([request_features(*r) for r in requests]))[:, 1]


def flagged(bundle: dict[str, Any], requests: list[Request]) -> np.ndarray:
    """Which requests the model would flag as attacks, at its own saved threshold."""
    return scores(bundle, requests) >= bundle["block_threshold"]


def _rate(bundle: dict[str, Any], requests: list[Request]) -> float:
    return float(flagged(bundle, requests).mean()) if requests else 0.0


def run_exam(baseline: dict[str, Any], candidate: dict[str, Any], corpora: Corpora, settings: WheelSettings) -> ExamResult:
    """Examine ``candidate`` against ``baseline``. Returns what was measured and every check that failed."""
    base_fpr, cand_fpr = _rate(baseline, corpora.normal), _rate(candidate, corpora.normal)
    base_odd = int(flagged(baseline, corpora.odd_and_real).sum())
    cand_odd = int(flagged(candidate, corpora.odd_and_real).sum())
    base_old, cand_old = _rate(baseline, corpora.old_attacks), _rate(candidate, corpora.old_attacks)
    base_new, cand_new = _rate(baseline, corpora.learned_holdout), _rate(candidate, corpora.learned_holdout)

    metrics = {
        "normal_requests": len(corpora.normal), "fpr_baseline": base_fpr, "fpr_candidate": cand_fpr,
        "odd_and_real_requests": len(corpora.odd_and_real), "odd_flagged_baseline": base_odd,
        "odd_flagged_candidate": cand_odd,
        "old_attacks": len(corpora.old_attacks), "old_recall_baseline": base_old, "old_recall_candidate": cand_old,
        "learned_holdout": len(corpora.learned_holdout), "learned_recall_baseline": base_new,
        "learned_recall_candidate": cand_new,
    }
    metrics = {k: round(v, 4) if isinstance(v, float) else v for k, v in metrics.items()}

    failures: list[str] = []
    if cand_fpr > base_fpr + settings.max_fpr_increase:
        failures.append(f"false-positives-rose ({base_fpr:.4f} -> {cand_fpr:.4f})")
    if cand_odd - base_odd > settings.max_extra_odd_flags:
        failures.append(f"harmless-input-flagged ({base_odd} -> {cand_odd})")
    if cand_old < base_old - settings.max_recall_drop:
        failures.append(f"old-attacks-missed ({base_old:.4f} -> {cand_old:.4f})")
    if not corpora.learned_holdout:
        failures.append("no-held-out-samples")
    elif cand_new - base_new < settings.min_gain:
        failures.append(f"nothing-learned ({base_new:.4f} -> {cand_new:.4f})")
    return ExamResult(not failures, failures, metrics)
