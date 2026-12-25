"""Retrain, examine, and (only if the exam passes) promote a model; then retire rules the new model makes redundant."""

import json
import logging
from datetime import datetime
from typing import Any

from wheel.config import WheelSettings
from wheel.confirm import Collection
from wheel.exam import Corpora, flagged, handwritten_attacks, handwritten_odd, run_exam, synthetic_normal
from wheel.families import has_payload
from wheel.modelstore import ModelStore
from wheel.retrain import fit, load_base, load_bundle, split_holdout, write_candidate
from wheel.rulestore import RuleStore
from wheel.turns import TurnLog

log = logging.getLogger("wheel")


def retrain_if_due(
    collection: Collection, rules: RuleStore, turns: TurnLog, turn: int, settings: WheelSettings, now: datetime
) -> dict[str, Any]:
    """Try to retrain once the cooldown has passed and enough confirmed attacks are waiting.

    Never raises: a failed attempt is recorded and the turn carries on, because the rules learned
    in the same turn are already active and must not be lost to a training error.
    """
    if not settings.retrain:
        return {"status": "off"}
    try:
        return _attempt(collection, rules, turns, turn, settings, now)
    except Exception as error:
        log.exception("retraining failed")
        reason = f"{type(error).__name__}: {error}"
        turns.remember_model(turn, "failed", None, {}, [reason])
        return {"status": "failed", "error": reason}


def _attempt(
    collection: Collection, rules: RuleStore, turns: TurnLog, turn: int, settings: WheelSettings, now: datetime
) -> dict[str, Any]:
    last = turns.last_model_attempt()
    if last is not None and now - last < settings.retrain_cooldown:
        return {"status": "skipped", "reason": "cooldown"}
    confirmed = [(s.path, s.query, s.body) for s in collection.samples if has_payload(s)]
    if len(confirmed) < settings.min_retrain_samples:
        return {"status": "skipped", "reason": "too-few-samples", "samples": len(confirmed)}
    store = ModelStore(settings.model_dir)
    baseline = load_bundle(store.baseline_dir())
    if baseline is None:
        return {"status": "skipped", "reason": "no-baseline"}  # train a first model with `python -m brain.train`

    earlier = turns.rule_examples()
    training, held_out = split_holdout(confirmed)
    corpora = Corpora(
        normal=synthetic_normal(settings.exam_normal_size),
        odd_and_real=handwritten_odd() + [(s.path, s.query, s.body) for s in collection.innocent],
        old_attacks=handwritten_attacks() + earlier,
        learned_holdout=held_out,
    )

    version = store.next_version()
    staging = store.stage(version)
    try:
        candidate = fit(baseline["kind"], load_base(settings), training + earlier, settings)
        write_candidate(candidate, store.baseline_dir(), staging)
        result = run_exam(baseline, candidate, corpora, settings)
        if not result.passed:
            store.discard(version)
            turns.remember_model(turn, "rejected", None, result.metrics, result.failures)
            log.info("candidate rejected: %s", result.failures)
            return {"status": "rejected", "failures": result.failures, **result.metrics}
        store.commit(version)
    except BaseException:
        store.discard(version)
        raise
    store.promote(version)  # the Gate notices the switch and reloads without a restart
    pruned = store.prune(settings.keep_versions)
    turns.remember_model(turn, "promoted", version, result.metrics, [])
    retired = _retire_redundant_rules(candidate, rules, turns, settings)
    log.info("model version %d promoted; %d rule(s) retired", version, len(retired))
    return {"status": "promoted", "version": version, "pruned": pruned, "rules_retired": retired, **result.metrics}


def _retire_redundant_rules(
    candidate: dict[str, Any], rules: RuleStore, turns: TurnLog, settings: WheelSettings
) -> list[str]:
    """Remove a learned rule once the new model catches the family it was made for.

    Only when the Gate enforces: in shadow mode the model only logs, so the rule is the only thing
    actually blocking the family and must stay.
    """
    if settings.brain_mode != "enforce":
        return []
    retired = []
    for row in turns.live_rules():
        examples = [(e["path"], e["query"], e["body"]) for e in json.loads(row["examples"] or "[]")]
        if not examples or float(flagged(candidate, examples).mean()) < settings.retire_coverage:
            continue
        rules.remove(row["rule_id"])
        turns.retire_rule(row["rule_id"], "model-catches-family")
        retired.append(row["rule_id"])
    return retired
