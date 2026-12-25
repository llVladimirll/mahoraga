"""Look at and remove learned rules: ``python -m wheel.manage list`` or ``remove RULE_ID``."""

import argparse
import sys

from redis import Redis

from wheel.config import WheelSettings
from wheel.rulestore import RuleStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage the rules the Wheel has learned.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show active rules and when they expire")
    remove = commands.add_parser("remove", help="deactivate one rule immediately")
    remove.add_argument("rule_id")
    args = parser.parse_args(argv)
    store = RuleStore(Redis.from_url(WheelSettings.from_env().redis_url, socket_timeout=5))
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


if __name__ == "__main__":
    sys.exit(main())
