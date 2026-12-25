"""Run the Wheel: ``python -m wheel.run`` for one turn, ``--every MINUTES`` to keep turning.

A turn reads what the decoy caught, keeps only what is confirmed hostile, groups it into attack
families and activates an instant, expiring rule for each family that has a safe one. Then, when enough is confirmed,
it retrains a candidate model and promotes it only if it passes the exam (see ``wheel.models``).
"""

import argparse
import logging
import sys
from collections import Counter
from datetime import datetime, timezone

from redis import Redis

from wheel import awareness_view, benign
from wheel.config import WheelSettings
from wheel.confirm import Collection, collect
from wheel.families import cluster, has_payload
from wheel.minirules import build_for_family
from wheel.models import retrain_if_due
from wheel.rulestore import RuleStore
from wheel.turns import TurnLog

log = logging.getLogger("wheel")
MAX_EXAMPLES = 8  # per rule


def run_turn(
    settings: WheelSettings, now: datetime | None = None, store: RuleStore | None = None
) -> dict:
    """Do one turn and record it. Returns the summary that was logged.

    A failure is recorded as a ``failed`` turn and re-raised, so a broken turn is never silent.
    """
    now = now or datetime.now(timezone.utc)
    turns = TurnLog(settings.sqlite_path)
    turn = turns.begin()
    try:
        collection = collect(settings, now)
        store = store or RuleStore(Redis.from_url(settings.redis_url, socket_timeout=5))
        learning = learn(collection, store, turns, turn, settings, now)
        learning["model"] = retrain_if_due(collection, store, turns, turn, settings, now)
        learning["awareness"] = awareness_view.read(store.redis)["level"]  # the Gate's level, noted for the record
    except Exception as error:
        turns.finish(turn, "failed", {"error": f"{type(error).__name__}: {error}"})
        raise
    summary = {"turn": turn, **collection.stats, **learning}
    turns.finish(turn, "learned" if learning["rules_new"] else "collected", summary)
    log.info("turn %d: %s", turn, summary)
    return summary


def learn(
    collection: Collection, store: RuleStore, turns: TurnLog, turn: int, settings: WheelSettings, now: datetime
) -> dict:
    """Group the confirmed samples into families and activate a safe rule for each one that has it."""
    payload = [s for s in collection.samples if has_payload(s)]
    families = [f for f in cluster(payload, settings.cluster_distance) if len(f) >= settings.min_family_size]
    if not families:  # nothing to learn: skip building the normal-traffic corpus
        return {"payload_samples": len(payload), "families": 0, "normal_requests": 0,
                "rules_new": 0, "rules_refreshed": 0, "rejected": {}}
    normal = benign.synthetic(settings.benign_size) + benign.from_samples(collection.innocent)
    rejected: Counter[str] = Counter()
    new = refreshed = 0
    for family in families:
        outcome = build_for_family(family, normal, settings)
        if outcome.rejected:
            rejected[outcome.rejected] += 1
        for rule in outcome.rules:
            if store.is_active(rule.id):
                refreshed += 1
            elif new >= settings.max_new_rules:
                rejected["turn-limit"] += 1
                continue
            else:
                new += 1
            store.activate(rule.id, rule.pattern, settings.rule_ttl, turn)
            turns.remember_rule(turn, rule.id, rule.pattern, rule.family_size, rule.covers, now + settings.rule_ttl,
                                _examples(family))
    return {
        "payload_samples": len(payload), "families": len(families), "normal_requests": len(normal),
        "rules_new": new, "rules_refreshed": refreshed, "rejected": dict(rejected),
    }


def _examples(family: list) -> list[dict[str, str]]:
    """A few of the family's (scrubbed) requests, kept so the family is remembered after the samples age out."""
    chosen = {(s.path, s.query, s.body) for s in family}
    return [{"path": p, "query": q, "body": b} for p, q, b in sorted(chosen)[:MAX_EXAMPLES]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Wheel.")
    parser.add_argument("--every", type=float, metavar="MINUTES", help="keep running a turn every MINUTES")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    settings = WheelSettings.from_env()
    if args.every is None:
        try:
            run_turn(settings)
        except Exception:
            log.exception("turn failed")
            return 1
        return 0
    return _run_forever(settings, args.every)


def _run_forever(settings: WheelSettings, minutes: float) -> int:
    from apscheduler.schedulers.blocking import BlockingScheduler  # only needed when scheduling

    def turn() -> None:
        try:
            run_turn(settings)
        except Exception:  # the schedule must survive one bad turn
            log.exception("turn failed")

    scheduler = BlockingScheduler()
    scheduler.add_job(turn, "interval", minutes=minutes, next_run_time=datetime.now())
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
