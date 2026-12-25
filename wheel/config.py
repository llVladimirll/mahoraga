"""Wheel settings, read from environment variables (the same .env as the Gate)."""

import os
from dataclasses import dataclass
from datetime import timedelta


@dataclass(frozen=True)
class WheelSettings:
    """How the Wheel decides what it may learn from."""

    sqlite_path: str = "data/mahoraga.db"
    window: timedelta = timedelta(days=7)  # only recent evidence counts
    visit: timedelta = timedelta(minutes=30)  # how close a sample must be to the evidence that confirms it
    min_rule_hits: int = 3  # blocked attacks a session needs to be "confirmed" without a trap hit
    confident_score: float = 0.9  # same meaning as the Gate's BRAIN_CONFIDENT_THRESHOLD
    session_cap: int = 50  # most samples one session may contribute
    max_samples: int = 2_000  # most samples one turn may learn from

    def __post_init__(self) -> None:
        if self.window <= timedelta(0) or self.visit <= timedelta(0):
            raise ValueError("WHEEL_WINDOW_DAYS and WHEEL_VISIT_MINUTES must be positive")
        if self.min_rule_hits < 1 or self.session_cap < 1 or self.max_samples < 1:
            raise ValueError("WHEEL_MIN_RULE_HITS, WHEEL_SESSION_CAP and WHEEL_MAX_SAMPLES must be at least 1")
        if not 0 < self.confident_score <= 1:
            raise ValueError("BRAIN_CONFIDENT_THRESHOLD must be above 0 and at most 1")

    @classmethod
    def from_env(cls) -> "WheelSettings":
        env = os.environ.get
        return cls(
            sqlite_path=env("SQLITE_PATH", cls.sqlite_path),
            window=timedelta(days=float(env("WHEEL_WINDOW_DAYS", "7"))),
            visit=timedelta(minutes=float(env("WHEEL_VISIT_MINUTES", "30"))),
            min_rule_hits=int(env("WHEEL_MIN_RULE_HITS", "3")),
            confident_score=float(env("BRAIN_CONFIDENT_THRESHOLD", "0.9")),
            session_cap=int(env("WHEEL_SESSION_CAP", "50")),
            max_samples=int(env("WHEEL_MAX_SAMPLES", "2000")),
        )
