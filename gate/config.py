"""Gate settings, read from environment variables."""

import os
from dataclasses import dataclass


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
        )
