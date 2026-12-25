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
    # --- retraining and the promotion exam
    model_dir: str = "data/models"
    retrain: bool = True
    min_retrain_samples: int = 20  # confirmed attack samples needed before a retrain is worth trying
    retrain_cooldown: timedelta = timedelta(hours=6)  # least time between attempts (promoted or not)
    learn_weight: int = 1  # how many times each learned sample is repeated in training (higher passes the exam less often)
    train_data: str = "data/train/dataset.csv"  # generated in memory if this file does not exist
    train_seed: int = 42
    train_fast: bool = False  # smaller models: only for quick checks and tests
    exam_normal_size: int = 3_000  # normal requests in the exam
    max_fpr_increase: float = 0.002  # false-positive rate may rise by at most this
    max_extra_odd_flags: int = 1  # odd-but-harmless and real innocent requests newly flagged, at most
    max_recall_drop: float = 0.01  # recall on the old attacks may fall by at most this
    min_gain: float = 0.1  # recall on held-out learned attacks must rise by at least this
    keep_versions: int = 5
    brain_mode: str = "shadow"  # the Gate's BRAIN_MODE: a rule is only retired when the model really blocks
    retire_coverage: float = 0.8  # a rule is retired when the new model catches this share of its examples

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
        if self.min_retrain_samples < 4 or self.learn_weight < 1 or self.keep_versions < 2:
            raise ValueError("WHEEL_MIN_RETRAIN_SAMPLES must be at least 4, WHEEL_LEARN_WEIGHT at least 1 "
                             "and WHEEL_KEEP_VERSIONS at least 2")
        if self.retrain_cooldown < timedelta(0) or self.exam_normal_size < 100:
            raise ValueError("WHEEL_RETRAIN_COOLDOWN_HOURS must not be negative and WHEEL_EXAM_NORMAL_SIZE at least 100")
        if not (0 <= self.max_fpr_increase <= 0.05 and 0 <= self.max_recall_drop <= 0.2 and 0 < self.min_gain <= 1
                and self.max_extra_odd_flags >= 0 and 0 < self.retire_coverage <= 1):
            raise ValueError("the promotion exam limits are out of range")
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
            model_dir=env("MODEL_DIR", cls.model_dir),
            retrain=env("WHEEL_RETRAIN", "on").lower() not in ("off", "0", "false", "no"),
            min_retrain_samples=int(env("WHEEL_MIN_RETRAIN_SAMPLES", "20")),
            retrain_cooldown=timedelta(hours=float(env("WHEEL_RETRAIN_COOLDOWN_HOURS", "6"))),
            learn_weight=int(env("WHEEL_LEARN_WEIGHT", "1")),
            train_data=env("WHEEL_TRAIN_DATA", cls.train_data),
            train_seed=int(env("WHEEL_TRAIN_SEED", "42")),
            exam_normal_size=int(env("WHEEL_EXAM_NORMAL_SIZE", "3000")),
            max_fpr_increase=float(env("WHEEL_MAX_FPR_INCREASE", "0.002")),
            max_extra_odd_flags=int(env("WHEEL_MAX_EXTRA_ODD_FLAGS", "1")),
            max_recall_drop=float(env("WHEEL_MAX_RECALL_DROP", "0.01")),
            min_gain=float(env("WHEEL_MIN_GAIN", "0.1")),
            keep_versions=int(env("WHEEL_KEEP_VERSIONS", "5")),
            retire_coverage=float(env("WHEEL_RETIRE_COVERAGE", "0.8")),
            brain_mode=env("BRAIN_MODE", "shadow").lower(),
        )
