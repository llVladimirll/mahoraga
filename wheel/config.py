"""Wheel settings, read from environment variables (the same .env as the Gate)."""

import os
from dataclasses import dataclass
from datetime import timedelta


@dataclass(frozen=True)
class WheelSettings:
    """How the Wheel decides what it may learn from."""

    sqlite_path: str = "data/mahoraga.db"
    redis_url: str = "redis://redis:6379/0"
    window: timedelta = timedelta(days=7)  # only recent evidence counts
    visit: timedelta = timedelta(minutes=30)  # how close a sample must be to the evidence that confirms it
    min_rule_hits: int = 3  # blocked attacks a session needs to be "confirmed" without a trap hit
    confident_score: float = 0.9  # same meaning as the Gate's BRAIN_CONFIDENT_THRESHOLD
    session_cap: int = 50  # most samples one session may contribute
    max_samples: int = 2_000  # most samples one turn may learn from
    # --- families and mini-rules
    cluster_distance: float = 0.7  # cosine distance under which two requests are the same family
    min_family_size: int = 3  # smaller groups are noise, not a family
    min_coverage: float = 0.8  # share of a family one rule must match
    max_rules_per_family: int = 3
    max_new_rules: int = 10  # most rules one turn may add: bounds the damage of any bad turn
    rule_ttl: timedelta = timedelta(hours=168)  # a rule expires unless a later turn re-learns it
    benign_size: int = 4_000  # synthetic normal requests every rule is tested against

    def __post_init__(self) -> None:
        if self.window <= timedelta(0) or self.visit <= timedelta(0):
            raise ValueError("WHEEL_WINDOW_DAYS and WHEEL_VISIT_MINUTES must be positive")
        if self.min_rule_hits < 1 or self.session_cap < 1 or self.max_samples < 1:
            raise ValueError("WHEEL_MIN_RULE_HITS, WHEEL_SESSION_CAP and WHEEL_MAX_SAMPLES must be at least 1")
        if self.min_family_size < 2 or self.max_rules_per_family < 1 or self.max_new_rules < 1:
            raise ValueError("WHEEL_MIN_FAMILY_SIZE must be at least 2; the rule limits at least 1")
        if not 0 < self.cluster_distance < 1 or not 0.5 <= self.min_coverage <= 1:
            raise ValueError("WHEEL_CLUSTER_DISTANCE must be in (0, 1) and WHEEL_MIN_COVERAGE in [0.5, 1]")
        if self.rule_ttl <= timedelta(0) or self.benign_size < 0:
            raise ValueError("WHEEL_RULE_TTL_HOURS must be positive and WHEEL_BENIGN_SIZE not negative")
        if not 0 < self.confident_score <= 1:
            raise ValueError("BRAIN_CONFIDENT_THRESHOLD must be above 0 and at most 1")

    @classmethod
    def from_env(cls) -> "WheelSettings":
        env = os.environ.get
        return cls(
            sqlite_path=env("SQLITE_PATH", cls.sqlite_path),
            redis_url=env("REDIS_URL", cls.redis_url),
            window=timedelta(days=float(env("WHEEL_WINDOW_DAYS", "7"))),
            visit=timedelta(minutes=float(env("WHEEL_VISIT_MINUTES", "30"))),
            min_rule_hits=int(env("WHEEL_MIN_RULE_HITS", "3")),
            confident_score=float(env("BRAIN_CONFIDENT_THRESHOLD", "0.9")),
            session_cap=int(env("WHEEL_SESSION_CAP", "50")),
            max_samples=int(env("WHEEL_MAX_SAMPLES", "2000")),
            cluster_distance=float(env("WHEEL_CLUSTER_DISTANCE", "0.7")),
            min_family_size=int(env("WHEEL_MIN_FAMILY_SIZE", "3")),
            min_coverage=float(env("WHEEL_MIN_COVERAGE", "0.8")),
            max_rules_per_family=int(env("WHEEL_MAX_RULES_PER_FAMILY", "3")),
            max_new_rules=int(env("WHEEL_MAX_NEW_RULES", "10")),
            rule_ttl=timedelta(hours=float(env("WHEEL_RULE_TTL_HOURS", "168"))),
            benign_size=int(env("WHEEL_BENIGN_SIZE", "4000")),
        )
