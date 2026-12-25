"""Decide which decoy samples the Wheel may learn from.

The decoy sees a mix of real attackers and real users the models misjudged. Learning from a
misjudged user teaches the firewall to block innocent people, and an attacker could try to
feed it samples on purpose. So the Wheel learns only from **confirmed** sessions, where
something other than the models' own opinion showed hostile intent:

* a hit on a trap path or a used honeytoken: both exist only inside the decoy, and the trap
  names are random per install, so a real user has no way to stumble on one; or
* at least ``min_rule_hits`` blocked requests from fixed rules, or from the pattern model at
  or above the confident score. One alone is not enough: a single fixed-rule false positive
  must not turn a real user into a training example.

Mini-rules the Wheel wrote itself (``wheel:*``) never confirm anything, or a bad rule would
confirm its own victims and reinforce itself. Rate limiting and Exit Guard rows are no
evidence of an attack either.

A session id is derived from the client address, so behind a shared address (a NAT, an office,
a proxy) one session can be many people. Evidence therefore vouches only for **its own visit**:
a sample is learned only if it falls within ``visit`` of a confirming signal, so a trap hit
today says nothing about a stranger who shared the address last week.

Even then the inputs are bounded: duplicates are dropped, one session can contribute only
``session_cap`` samples, and one turn only ``max_samples`` in total.
"""

import bisect
import hashlib
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from brain.eyes import normalise
from wheel.config import WheelSettings

STRONG_ACTIONS = frozenset({"trap-hit", "honeytoken-used"})
BLOCKING_ACTIONS = frozenset({"blocked", "shadow-block"})
NOT_EVIDENCE_PREFIXES = ("decoy:", "exit-guard", "rate-limit", "wheel:")


class NotReady(Exception):
    """The Gate's tables are missing or too old for the Wheel to read."""


@dataclass(frozen=True)
class Sample:
    """One scrubbed request from a confirmed session."""

    id: int
    ts: str
    session: str
    method: str
    path: str
    query: str
    body: str
    reason: str  # why the Gate routed it (uncertain-attack, unusual, sticky, ...)
    confirmed_by: str  # trap, honeytoken or rules


@dataclass
class Evidence:
    """Why a session is confirmed, and when the confirming signals happened (sorted, UTC)."""

    kind: str  # trap, honeytoken or rules
    times: list[datetime] = field(default_factory=list)

    def covers(self, moment: datetime, visit: timedelta) -> bool:
        """Is some confirming signal within ``visit`` of ``moment``?"""
        index = bisect.bisect_left(self.times, moment)
        nearby = self.times[max(0, index - 1): index + 1]
        return any(abs(moment - when) <= visit for when in nearby)


@dataclass
class Collection:
    """What one turn may learn from, and how the rest was filtered out."""

    samples: list[Sample] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    # Decoyed requests that were NOT confirmed hostile (real users the models misjudged, or
    # strangers on a shared address). Rules are tested against them as real normal traffic.
    innocent: list[Sample] = field(default_factory=list)


def collect(settings: WheelSettings, now: datetime | None = None) -> Collection:
    """Read the attack log and the sample store and return the learnable samples."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - settings.window).isoformat()
    with closing(_open_read_only(settings.sqlite_path)) as conn:
        _check_tables(conn)
        confirmed = _confirmed_sessions(conn, cutoff, settings)
        rows = _sample_rows(conn, cutoff)
    return _filter(rows, confirmed, settings)


def _open_read_only(path: str) -> sqlite3.Connection:
    """The Wheel only reads the Gate's tables; it never writes to them."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _check_tables(conn: sqlite3.Connection) -> None:
    """Fail with a clear message if the Gate has not created (or upgraded) its tables yet."""
    needed = {"attacks": "session", "samples": "session"}
    for table, column in needed.items():
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            raise NotReady(
                f"table '{table}' has no '{column}' column (or does not exist): "
                "start the Gate once with a version that records it, then run the Wheel again"
            )


def _confirmed_sessions(conn: sqlite3.Connection, cutoff: str, settings: WheelSettings) -> dict[str, Evidence]:
    """Map each confirmed session id to the evidence that confirms it."""
    strong: dict[str, Evidence] = {}
    rule_hits: dict[str, list[datetime]] = {}
    query = "SELECT session, rule, action, score, ts FROM attacks WHERE session IS NOT NULL AND ts >= ?"
    for row in conn.execute(query, (cutoff,)):
        session, rule, action, score = row["session"], row["rule"], row["action"], row["score"]
        when = _parse(row["ts"])
        if action in STRONG_ACTIONS:
            kind = "trap" if action == "trap-hit" else "honeytoken"
            evidence = strong.setdefault(session, Evidence(kind))
            if kind == "trap":
                evidence.kind = "trap"  # a trap hit is the stronger record
            evidence.times.append(when)
        elif action in BLOCKING_ACTIONS and _is_attack_evidence(rule, score, settings.confident_score):
            rule_hits.setdefault(session, []).append(when)
    confirmed = strong
    for session, times in rule_hits.items():
        if len(times) >= settings.min_rule_hits:  # fewer than that is not evidence at all
            confirmed.setdefault(session, Evidence("rules")).times.extend(times)
    for evidence in confirmed.values():
        evidence.times.sort()
    return confirmed


def _parse(timestamp: str) -> datetime:
    when = datetime.fromisoformat(timestamp)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _is_attack_evidence(rule: str, score: float | None, confident_score: float) -> bool:
    if rule.startswith(NOT_EVIDENCE_PREFIXES):
        return False
    if rule.startswith("brain:"):
        return score is not None and score >= confident_score
    return True  # a fixed rule


def _sample_rows(conn: sqlite3.Connection, cutoff: str) -> list[sqlite3.Row]:
    """Newest first, so the caps below keep the freshest evidence."""
    return conn.execute(
        "SELECT id, ts, session, method, path, query, body, reason FROM samples WHERE ts >= ? ORDER BY id DESC",
        (cutoff,),
    ).fetchall()


def _filter(rows: list[sqlite3.Row], confirmed: dict[str, Evidence], settings: WheelSettings) -> Collection:
    stats = {"seen": len(rows), "unconfirmed": 0, "out_of_visit": 0, "duplicates": 0, "session_capped": 0,
             "over_limit": 0}
    kept: list[Sample] = []
    innocent: list[Sample] = []
    per_session: dict[str, int] = {}
    seen_keys: set[str] = set()
    for row in rows:
        session = row["session"]
        if session not in confirmed:
            stats["unconfirmed"] += 1
            _keep_as_innocent(innocent, row, settings)
            continue
        if not confirmed[session].covers(_parse(row["ts"]), settings.visit):
            stats["out_of_visit"] += 1
            _keep_as_innocent(innocent, row, settings)
            continue
        key = _dedupe_key(row)
        if key in seen_keys:
            stats["duplicates"] += 1
            continue
        if per_session.get(session, 0) >= settings.session_cap:
            stats["session_capped"] += 1
            continue
        if len(kept) >= settings.max_samples:
            stats["over_limit"] += 1
            continue
        seen_keys.add(key)
        per_session[session] = per_session.get(session, 0) + 1
        kept.append(_to_sample(row, confirmed[session].kind))
    kept.reverse()  # oldest first reads naturally
    stats["kept"] = len(kept)
    stats["confirmed_sessions"] = len(confirmed)
    return Collection(kept, stats, innocent)


def _keep_as_innocent(innocent: list[Sample], row: sqlite3.Row, settings: WheelSettings) -> None:
    """Remember a decoyed request as normal traffic, unless the models themselves called it an attack."""
    if row["reason"] != "uncertain-attack" and len(innocent) < settings.max_samples:
        innocent.append(_to_sample(row, "none"))


def _dedupe_key(row: sqlite3.Row) -> str:
    """Same request after decoding and de-obfuscation counts as one sample."""
    text = " ".join((row["method"], row["path"], row["query"], row["body"]))
    return hashlib.blake2b(normalise(text).encode(), digest_size=16).hexdigest()


def _to_sample(row: sqlite3.Row, confirmed_by: str) -> Sample:
    return Sample(
        id=row["id"], ts=row["ts"], session=row["session"], method=row["method"], path=row["path"],
        query=row["query"], body=row["body"], reason=row["reason"], confirmed_by=confirmed_by,
    )
