"""Look at and control what the Wheel has learned.

    python -m wheel.manage list              active learned rules and when they expire
    python -m wheel.manage remove RULE_ID    deactivate one rule immediately
    python -m wheel.manage models            model versions and recent retraining attempts
    python -m wheel.manage rollback          go back one model version (or to the original models)
    python -m wheel.manage awareness         the Gate's current awareness level and recent changes
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone

from redis import Redis

from wheel.config import WheelSettings
from wheel.modelstore import ModelStore
from wheel.rulestore import RuleStore
from wheel.turns import TurnLog


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage what the Wheel has learned.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show active rules and when they expire")
    remove = commands.add_parser("remove", help="deactivate one rule immediately")
    remove.add_argument("rule_id")
    commands.add_parser("models", help="show model versions and recent retraining attempts")
    commands.add_parser("rollback", help="switch back to the previous model version, or to the original models")
    commands.add_parser("awareness", help="show the Gate's awareness level (calm, alert, critical)")
    args = parser.parse_args(argv)
    settings = WheelSettings.from_env()
    if args.command == "models":
        return _models(settings)
    if args.command == "rollback":
        return _rollback(settings)
    if args.command == "awareness":
        return _awareness(settings)
    return _rules(settings, args)


def _rules(settings: WheelSettings, args: argparse.Namespace) -> int:
    store = RuleStore(Redis.from_url(settings.redis_url, socket_timeout=5))
    if args.command == "list":
        rules = store.active()
        for rule_id, rule in sorted(rules.items()):
            print(f"{rule_id}  expires in {rule['ttl_seconds'] // 3600}h  turn {rule['turn']}  {rule['pattern']}")
        if not rules:
            print("no active rules")
        return 0
    if store.remove(args.rule_id):
        print(f"removed {args.rule_id}")
        return 0
    print(f"no active rule {args.rule_id}", file=sys.stderr)
    return 1


def _models(settings: WheelSettings) -> int:
    store = ModelStore(settings.model_dir)
    current = store.current_version()
    print("in use:", "the original models" if current is None else f"version {current}")
    print("versions:", ", ".join(map(str, store.versions())) or "none")
    attempts = TurnLog(settings.sqlite_path).models(limit=10)
    for row in attempts:
        failures = json.loads(row["failures"])
        detail = f"version {row['version']}" if row["version"] else "; ".join(failures)
        print(f"  turn {row['turn']:>3}  {row['created_at'][:19]}  {row['status']:<9} {detail}")
    if not attempts:
        print("no retraining attempts yet")
    return 0


def _awareness(settings: WheelSettings) -> int:
    from wheel import awareness_view

    state = awareness_view.read(Redis.from_url(settings.redis_url, socket_timeout=5))
    print(f"awareness level: {state['level']}")
    print(f"recent hostile events: {state['events']} from {state['sessions']} session(s), {state['thefts']} confirmed theft(s)")
    if state["since"]:
        print(f"at this level since {datetime.fromtimestamp(state['since'], timezone.utc):%Y-%m-%d %H:%M:%S} UTC")
    for row in _recent_changes(settings.sqlite_path):
        print(f"  {row['ts']}  {row['from_level']} -> {row['to_level']}  ({row['sessions']} session(s), {row['events']} event(s))")
    return 0


def _recent_changes(path: str) -> list:
    """The last few level changes the Gate recorded (none if it has not recorded any yet)."""
    try:
        with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM awareness_changes ORDER BY id DESC LIMIT 8").fetchall()
    except sqlite3.Error:
        return []


def _rollback(settings: WheelSettings) -> int:
    try:
        now_in_use = ModelStore(settings.model_dir).rollback()
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    print(f"rolled back to {now_in_use} (the Gate picks it up within seconds)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
