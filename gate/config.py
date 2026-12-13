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

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            upstream_url=os.environ.get("UPSTREAM_URL", "http://juice-shop:3000").rstrip("/"),
            upstream_timeout=float(os.environ.get("UPSTREAM_TIMEOUT_SECONDS", "30")),
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
            log_file=os.environ.get("LOG_FILE") or None,
        )
