"""Gate settings, read from environment variables."""

import os
from dataclasses import dataclass


def _optional_float(name: str) -> float | None:
    value = os.environ.get(name, "").strip()
    return float(value) if value else None


DECOY_MODES = ("off", "shadow", "on")


@dataclass(frozen=True)
class Settings:
    """Runtime configuration for the Gate."""

    upstream_url: str
    upstream_timeout: float
    log_level: str
    log_file: str | None
    redis_url: str = "redis://redis:6379/0"
    sqlite_path: str = "data/mahoraga.db"
    rate_limit_requests: int = 300
    rate_limit_window: int = 60
    ban_after_blocks: int = 5
    ban_seconds: int = 900
    brain_mode: str = "shadow"  # shadow = score and log only; enforce = the model may block
    model_dir: str = "data/models"
    brain_block_threshold: float | None = None  # None = use the threshold saved with the model
    brain_anomaly_threshold: float | None = None
    # An attack scoring at or above this is "confident": blocked, never sent to the decoy.
    # Below it (but above the block threshold) is "uncertain": the decoy takes it, if enabled.
    brain_confident_threshold: float = 0.9
    exit_guard_enabled: bool = True
    exit_guard_max_bytes: int = 2_000_000
    exit_guard_bulk_rows: int = 150
    exit_guard_max_emails: int = 15
    # The decoy is optional. off = never used: unusual requests are forwarded and flagged.
    # shadow = log where requests would go, but still forward. on = send them to the decoy.
    decoy_mode: str = "off"
    decoy_url: str = "http://decoy:8081"
    decoy_sticky_seconds: int = 600
    decoy_timeout: float = 3.0
    # Rules the Wheel has learned (kept in Redis). 0 seconds turns the feature off.
    learned_rules_refresh_seconds: float = 10.0
    # How often the Gate checks whether the Wheel promoted a new model. 0 turns hot reloading off.
    model_reload_seconds: float = 15.0
    # Where the per-install key lives and which decoy definition lists the trap paths.
    # None disables trap and honeytoken watching (tests, or no decoy files at all).
    decoy_key_file: str | None = None
    decoy_definition: str | None = None

    def __post_init__(self) -> None:
        if self.decoy_mode not in DECOY_MODES:
            raise ValueError(f"DECOY_MODE must be one of {DECOY_MODES}, got {self.decoy_mode!r}")
        if not 0 < self.brain_confident_threshold <= 1:
            raise ValueError("BRAIN_CONFIDENT_THRESHOLD must be above 0 and at most 1")

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            upstream_url=os.environ.get("UPSTREAM_URL", "http://juice-shop:3000").rstrip("/"),
            upstream_timeout=float(os.environ.get("UPSTREAM_TIMEOUT_SECONDS", "30")),
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
            log_file=os.environ.get("LOG_FILE") or None,
            redis_url=os.environ.get("REDIS_URL", "redis://redis:6379/0"),
            sqlite_path=os.environ.get("SQLITE_PATH", "data/mahoraga.db"),
            rate_limit_requests=int(os.environ.get("RATE_LIMIT_REQUESTS", "300")),
            rate_limit_window=int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60")),
            ban_after_blocks=int(os.environ.get("BAN_AFTER_BLOCKS", "5")),
            ban_seconds=int(os.environ.get("BAN_SECONDS", "900")),
            brain_mode=os.environ.get("BRAIN_MODE", "shadow").lower(),
            model_dir=os.environ.get("MODEL_DIR", "data/models"),
            brain_block_threshold=_optional_float("BRAIN_BLOCK_THRESHOLD"),
            brain_anomaly_threshold=_optional_float("BRAIN_ANOMALY_THRESHOLD"),
            brain_confident_threshold=float(os.environ.get("BRAIN_CONFIDENT_THRESHOLD", "0.9")),
            exit_guard_enabled=os.environ.get("EXIT_GUARD_ENABLED", "true").lower() == "true",
            exit_guard_max_bytes=int(os.environ.get("EXIT_GUARD_MAX_BYTES", "2000000")),
            exit_guard_bulk_rows=int(os.environ.get("EXIT_GUARD_BULK_ROWS", "150")),
            exit_guard_max_emails=int(os.environ.get("EXIT_GUARD_MAX_EMAILS", "15")),
            decoy_mode=os.environ.get("DECOY_MODE", "off").strip().lower(),
            decoy_url=os.environ.get("DECOY_URL", "http://decoy:8081").rstrip("/"),
            decoy_sticky_seconds=int(os.environ.get("DECOY_STICKY_SECONDS", "600")),
            decoy_timeout=float(os.environ.get("DECOY_TIMEOUT_SECONDS", "3")),
            learned_rules_refresh_seconds=float(os.environ.get("LEARNED_RULES_REFRESH_SECONDS", "10")),
            model_reload_seconds=float(os.environ.get("MODEL_RELOAD_SECONDS", "15")),
            decoy_key_file=os.environ.get("DECOY_KEY_FILE", "data/decoy/install.key") or None,
            decoy_definition=os.environ.get("DECOY_DEFINITION", "decoy/definitions/juice-shop.yaml") or None,
        )
