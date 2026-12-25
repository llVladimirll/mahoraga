"""Run the Wheel: ``python -m wheel.run`` for one turn, ``--every MINUTES`` to keep turning.

A turn reads what the decoy caught, keeps only what is confirmed hostile, and logs what it
found. (Families, mini-rules, retraining and the promotion exam are added on top of this.)
"""

import argparse
import logging
import sys
from datetime import datetime

from wheel.config import WheelSettings
from wheel.confirm import collect
from wheel.turns import TurnLog

log = logging.getLogger("wheel")


def run_turn(settings: WheelSettings, now: datetime | None = None) -> dict:
    """Do one turn and record it. Returns the summary that was logged.

    A failure is recorded as a ``failed`` turn and re-raised, so a broken turn is never silent.
    """
    turns = TurnLog(settings.sqlite_path)
    turn = turns.begin()
    try:
        collection = collect(settings, now)
    except Exception as error:
        turns.finish(turn, "failed", {"error": f"{type(error).__name__}: {error}"})
        raise
    summary = {"turn": turn, **collection.stats}
    turns.finish(turn, "collected", summary)
    log.info("turn %d: %s", turn, summary)
    return summary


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
