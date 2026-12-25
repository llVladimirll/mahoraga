"""Measure the Gate on the frozen blind set (``scripts/blind_corpus.py``).

Run:  python -m scripts.evaluate_blind [--models data/models] [--threshold 0.2]

It reports how many unseen-family attacks are stopped, split into fixed rules, the Brain's pattern model and
"unusual only", and which harmless requests were flagged. Read the numbers; do not tune against them.
"""

import argparse
import tempfile
from dataclasses import replace
from pathlib import Path

from brain.brain import Brain
from gate.config import Settings
from scripts.blind_corpus import blind_attack_requests, blind_harmless_requests, content_hash, FROZEN_SHA256
from scripts.evaluate_gate import listing, run_gate, summarise, table


def measure(models: Path, threshold: float | None = None) -> dict:
    """Run both blind sets through the whole Gate and return the raw results."""
    brain = Brain.load(models, block_threshold=threshold)
    if not brain.loaded:
        raise SystemExit(f"no models in {models}; run `python -m brain.train` first")
    with tempfile.TemporaryDirectory() as folder:
        base = Settings(
            upstream_url="http://upstream.test", upstream_timeout=5, log_level="ERROR", log_file=None,
            sqlite_path="", model_dir=str(models), brain_mode="shadow",
            rate_limit_requests=10**9, ban_after_blocks=10**9,
        )
        results = {}
        for name, requests in (("attacks", list(blind_attack_requests())), ("harmless", list(blind_harmless_requests()))):
            settings = replace(base, sqlite_path=str(Path(folder) / f"{name}.db"))
            results[name] = run_gate(settings, brain, requests)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the Gate on the frozen blind set.")
    parser.add_argument("--models", type=Path, default=Path("data/models"))
    parser.add_argument("--threshold", type=float, default=None, help="override the Brain's block threshold")
    args = parser.parse_args()
    if content_hash() != FROZEN_SHA256:
        raise SystemExit("the blind set was edited; it is frozen (see scripts/blind_corpus.py)")
    results = measure(args.models, args.threshold)
    attacks, harmless = results["attacks"], results["harmless"]
    print(table("Blind unseen families (no rules, no training data)", summarise(attacks)))
    print()
    flagged = {"rule", "brain", "unusual"}
    print(table("Blind harmless requests and logins", summarise(harmless)))
    print()
    print(listing("Blind attacks not stopped", attacks, {"missed", "vetoed"}))
    print()
    print(listing("Harmless requests that were flagged (false positives)", harmless, flagged))


if __name__ == "__main__":
    main()
