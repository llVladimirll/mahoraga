"""Gate settings, read from environment variables."""

import os
from dataclasses import dataclass

from brain.brain import MIN_TIGHTENING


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
    brain_veto: bool = True  # let the profile stage withdraw uncertain flags (needs data/models/profile.json)
    brain_exemptions: bool = True  # honour a pattern an operator marked as normal in the dashboard (never over a danger signal)
    # Largest request body the Gate reads and inspects. Scanning costs CPU on the one event loop, so an
    # unbounded body lets a few requests stall everyone. Larger bodies get a 413 and are never buffered.
    max_body_bytes: int = 262_144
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
    # Awareness levels (calm / alert / critical): how worried the firewall is, from recent hostile events.
    awareness_enabled: bool = True
    awareness_window_seconds: int = 600  # hostile events older than this no longer count
    awareness_hold_seconds: int = 300  # a raised level lasts at least this long, and drops one step at a time
    awareness_refresh_seconds: float = 5.0  # how often the level is recomputed
    awareness_alert_sessions: int = 2  # distinct hostile sessions that raise Alert (one confirmed theft also does)
    awareness_critical_sessions: int = 4  # ... and Critical (a confirmed theft plus a second session also does)
    awareness_alert_factor: float = 0.9  # the Brain's thresholds are multiplied by this at Alert
    awareness_critical_factor: float = 0.8  # ... and by this at Critical
    awareness_critical_rate_factor: float = 0.25  # at Critical, suspicious clients get this share of the rate limit
    # Where the per-install key lives and which decoy definition lists the trap paths.
    # None disables trap and honeytoken watching (tests, or no decoy files at all).
    decoy_key_file: str | None = None
    decoy_definition: str | None = None
    # Where the dashboard saves an edited definition (read here, never written). None: no hot reload.
    decoy_runtime_dir: str | None = None

    def __post_init__(self) -> None:
        if self.decoy_mode not in DECOY_MODES:
            raise ValueError(f"DECOY_MODE must be one of {DECOY_MODES}, got {self.decoy_mode!r}")
        if not 0 < self.brain_confident_threshold <= 1:
            raise ValueError("BRAIN_CONFIDENT_THRESHOLD must be above 0 and at most 1")
        if not MIN_TIGHTENING <= self.awareness_critical_factor <= self.awareness_alert_factor <= 1:
            raise ValueError(f"AWARENESS_CRITICAL_FACTOR <= AWARENESS_ALERT_FACTOR <= 1, and neither below {MIN_TIGHTENING}")
        if not 0 < self.awareness_critical_rate_factor <= 1:
            raise ValueError("AWARENESS_CRITICAL_RATE_FACTOR must be above 0 and at most 1")
        if not 1 <= self.awareness_alert_sessions < self.awareness_critical_sessions:
            # Critical above at least 1 means at least 2 sources: one source on its own can never reach it.
            raise ValueError("AWARENESS_ALERT_SESSIONS must be at least 1 and below AWARENESS_CRITICAL_SESSIONS")
        if self.awareness_window_seconds < 1 or self.awareness_hold_seconds < 0 or self.awareness_refresh_seconds < 0:
            raise ValueError("the awareness window must be positive, and the hold and refresh times not negative")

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
            brain_veto=os.environ.get("BRAIN_VETO", "on").strip().lower() not in ("off", "false", "0", "no"),
            brain_exemptions=os.environ.get("BRAIN_EXEMPTIONS", "on").strip().lower() not in ("off", "false", "0", "no"),
            max_body_bytes=int(os.environ.get("MAX_BODY_BYTES", "262144")),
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
            awareness_enabled=os.environ.get("AWARENESS", "on").strip().lower() not in ("off", "0", "false", "no"),
            awareness_window_seconds=int(os.environ.get("AWARENESS_WINDOW_SECONDS", "600")),
            awareness_hold_seconds=int(os.environ.get("AWARENESS_HOLD_SECONDS", "300")),
            awareness_refresh_seconds=float(os.environ.get("AWARENESS_REFRESH_SECONDS", "5")),
            awareness_alert_sessions=int(os.environ.get("AWARENESS_ALERT_SESSIONS", "2")),
            awareness_critical_sessions=int(os.environ.get("AWARENESS_CRITICAL_SESSIONS", "4")),
            awareness_alert_factor=float(os.environ.get("AWARENESS_ALERT_FACTOR", "0.9")),
            awareness_critical_factor=float(os.environ.get("AWARENESS_CRITICAL_FACTOR", "0.8")),
            awareness_critical_rate_factor=float(os.environ.get("AWARENESS_CRITICAL_RATE_FACTOR", "0.25")),
            decoy_key_file=os.environ.get("DECOY_KEY_FILE", "data/decoy/install.key") or None,
            decoy_definition=os.environ.get("DECOY_DEFINITION", "decoy/definitions/juice-shop.yaml") or None,
            decoy_runtime_dir=os.environ.get("DECOY_RUNTIME_DIR", "data/decoy-config") or None,
        )
