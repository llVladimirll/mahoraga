"""Measure the Gate (fixed rules + Brain) on attacks and on real normal traffic.

Runs the whole Gate in-process against a stand-in upstream, with your trained
models from ``data/models``. Nothing leaves your machine.

Run:  python -m scripts.evaluate_gate --log data/gate.log [--sweep]
"""

import argparse
import json
import sqlite3
import tempfile
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

import httpx
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from brain.brain import Brain
from brain.eyes import body_parts
from brain.rules import match_request
from gate.config import Settings
from gate.main import create_app
from scripts.eval_corpus import ADDED, BENIGN_ODD, KNOWN, UNSEEN

SEARCH = "/rest/products/search"
LOGIN = "/rest/user/login"


def attack_requests(corpus: dict[str, tuple[str, ...]]):
    """Each payload is sent twice: in a query parameter and in a JSON body."""
    for family, payloads in corpus.items():
        for payload in payloads:
            yield family, "GET", SEARCH, f"q={quote(payload, safe='')}", ""
            yield family, "POST", LOGIN, "", json.dumps({"email": payload, "password": "x"})


def odd_normal_requests():
    """Unusual-looking but harmless input, in a query parameter and in a JSON body."""
    for text in BENIGN_ODD:
        if "\n" not in text:  # a line break in a URL query is treated as header injection
            yield "odd", "GET", SEARCH, f"q={quote(text, safe='')}", ""
        yield "odd", "POST", "/api/Feedbacks", "", json.dumps({"comment": text, "rating": 4})


def normal_requests(log: Path, own_attacks: set[tuple[str, str]]):
    """Distinct requests the app really answered with 2xx/3xx, minus my own attack tests."""
    seen = set()
    for line in log.read_text().splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        key = (row["path"], row["query"])
        if (200 <= row["status"] < 400 and row["method"] == "GET" and key not in seen
                and key not in own_attacks and row["path"] != "/_gate/health"):
            seen.add(key)
            yield row["path"], row["query"]


def build_client(settings: Settings, brain: Brain) -> TestClient:
    upstream = httpx.MockTransport(lambda request: httpx.Response(200, text="ok"))
    return TestClient(create_app(settings, transport=upstream, redis=FakeAsyncRedis(), brain=brain))


def classify(status: int, rows: list[sqlite3.Row]) -> str:
    rules = [r for r in rows if r["action"] == "blocked" and not r["rule"].startswith("brain")]
    if status == 403 and rules:
        return "rule"
    if any(r["action"] in ("shadow-block", "blocked") and r["rule"] == "brain:pattern" for r in rows):
        return "brain"
    if any(r["action"] == "unusual" for r in rows):
        return "unusual"
    return "missed"


def run_gate(settings: Settings, brain: Brain, requests) -> list[tuple[str, str, str]]:
    """Send ``requests`` through the Gate; return (group, outcome, what was sent) for each."""
    results = []
    with build_client(settings, brain) as client:
        connection = sqlite3.connect(settings.sqlite_path)
        connection.row_factory = sqlite3.Row
        for group, method, path, query, body in requests:
            last = connection.execute("SELECT COALESCE(MAX(id), 0) FROM attacks").fetchone()[0]
            url = f"{path}?{query}" if query else path
            response = client.request(method, url, content=body or None)
            rows = connection.execute("SELECT * FROM attacks WHERE id > ?", (last,)).fetchall()
            sent = f"{method} {url}" if method == "GET" else f"{method} {path} {body}"
            results.append((group, classify(response.status_code, rows), sent[:110]))
    return results


def summarise(results: list[tuple[str, str, str]]) -> dict[str, Counter]:
    groups: dict[str, Counter] = defaultdict(Counter)
    for group, outcome, _ in results:
        groups[group][outcome] += 1
        groups["ALL"][outcome] += 1
    return groups


def table(title: str, groups: dict[str, Counter]) -> str:
    lines = [f"### {title}", "", "| group | requests | fixed rules | Brain only | unusual only | missed |", "|---|---|---|---|---|---|"]
    for name in sorted(groups, key=lambda g: (g == "ALL", g)):
        c, n = groups[name], sum(groups[name].values())
        pct = lambda key: f"{c[key]} ({c[key] / n:.0%})"
        lines.append(f"| {name} | {n} | {pct('rule')} | {pct('brain')} | {pct('unusual')} | {pct('missed')} |")
    return "\n".join(lines)


def listing(title: str, results: list[tuple[str, str, str]], outcomes: set[str]) -> str:
    """The individual requests with the given outcomes (misses, or flagged normal traffic)."""
    rows = [f"- `{sent}` ({group}, {outcome})" for group, outcome, sent in results if outcome in outcomes]
    return f"### {title}\n\n" + ("\n".join(rows) if rows else "none")


def sweep(model_dir: Path, attacks, normal, odd, thresholds: list[float | None]) -> str:
    """Detection vs false positives as the Brain's block threshold moves."""
    lines = ["### Block-threshold sweep (fixed rules + Brain pattern model)", "",
             "| threshold | known | added families | unseen families | real normal flagged | odd-but-normal flagged |", "|---|---|---|---|---|---|"]
    for threshold in thresholds:
        brain = Brain.load(model_dir, block_threshold=threshold)
        label = "saved" if threshold is None else f"{threshold:g}"
        cells = []
        for requests in (attacks["known"], attacks["added"], attacks["unseen"], normal, odd):
            hits = 0
            for _, _, path, query, body in requests:
                hits += bool(match_request(path, query, body_parts(body))) or brain.assess(path, query, body).verdict == "attack"
            cells.append(f"{hits}/{len(requests)} ({hits / len(requests):.0%})")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the Gate on attacks and real traffic.")
    parser.add_argument("--log", type=Path, default=Path("data/gate.log"))
    parser.add_argument("--models", type=Path, default=Path("data/models"))
    parser.add_argument("--sweep", action="store_true")
    args = parser.parse_args()

    brain = Brain.load(args.models)
    if not brain.loaded:
        raise SystemExit(f"no models in {args.models}; run `python -m brain.train` first")
    known, added, unseen = list(attack_requests(KNOWN)), list(attack_requests(ADDED)), list(attack_requests(UNSEEN))
    own = {(SEARCH, f"q={quote(p, safe='')}") for _, ps in KNOWN.items() for p in ps}
    normal = [("normal", "GET", path, query, "") for path, query in normal_requests(args.log, own)]

    odd = list(odd_normal_requests())
    with tempfile.TemporaryDirectory() as folder:
        base = Settings(
            upstream_url="http://upstream.test", upstream_timeout=5, log_level="ERROR", log_file=None,
            sqlite_path="", model_dir=str(args.models), brain_mode="shadow",
            rate_limit_requests=10**9, ban_after_blocks=10**9,
        )
        results, raw = {}, {}
        for name, requests in (("known attacks", known), ("added families", added), ("unseen families", unseen),
                               ("real normal traffic", normal), ("odd normal input", odd)):
            settings = replace(base, sqlite_path=str(Path(folder) / f"{name.replace(' ', '_')}.db"))
            raw[name] = run_gate(settings, brain, requests)
            results[name] = summarise(raw[name])

    print(table("Known attack families (SQLi, XSS, traversal, command injection)", {
        k: v for k, v in results["known attacks"].items()}))
    print()
    print(table("Added families (rules + training data exist; payloads written afterwards)", results["added families"]))
    print()
    print(table("Unseen attack families (no rules, no training data)", results["unseen families"]))
    print()
    print(table("Real normal traffic replayed from the Gate log", {"ALL": summarise(raw["real normal traffic"])["ALL"]}))
    print()
    print(table("Odd-but-harmless input (URLs, JSON, code, accents, math...)", {"ALL": summarise(raw["odd normal input"])["ALL"]}))
    print()
    print(listing("Missed known attacks", raw["known attacks"], {"missed"}))
    print()
    print(listing("Missed added-family attacks", raw["added families"], {"missed"}))
    print()
    print(listing("Missed unseen-family attacks", raw["unseen families"], {"missed"}))
    print()
    print(listing("Normal-traffic requests that were flagged", raw["real normal traffic"], {"rule", "brain", "unusual"}))
    print()
    print(listing("Odd-but-harmless inputs that were flagged (false positives)", raw["odd normal input"], {"rule", "brain", "unusual"}))
    if args.sweep:
        print()
        print(sweep(args.models, {"known": known, "added": added, "unseen": unseen}, normal, odd, [None, 0.2, 0.3, 0.4, 0.5, 0.7]))


if __name__ == "__main__":
    main()
