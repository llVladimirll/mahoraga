"""Dashboard settings, read from environment variables (the same .env as the Gate)."""

import os
from dataclasses import dataclass

MIN_PASSWORD_LENGTH = 12
# Values that look like the template's examples; a dashboard that can rewrite the decoy must not run on them.
OBVIOUS_PASSWORDS = {"changeme", "change-me", "change_me", "password", "admin", "mahoraga", "example"}


class ConfigError(ValueError):
    """The dashboard is not safe to start with these settings."""


@dataclass(frozen=True)
class DashboardSettings:
    password: str = ""
    sqlite_path: str = "data/mahoraga.db"
    redis_url: str = "redis://redis:6379/0"
    session_minutes: int = 60
    cookie_secure: bool = False  # turn on when TLS is terminated in front of the dashboard
    poll_seconds: float = 1.0  # how often the live feed looks for new rows
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "[::1]")
    # Where an edited decoy definition is saved (the decoy and the Gate follow it), and the shipped one it replaces.
    decoy_config_dir: str = "data/decoy-config"
    decoy_definition: str = "decoy/definitions/juice-shop.yaml"
    exemption_default_days: int = 7  # how long "mark as normal" lasts unless the operator picks another
    exemption_max_days: int = 30
    # Not read from the environment: fixed limits, and a way for tests to end the live feed.
    login_max_failures: int = 5
    login_lock_seconds: int = 300
    login_delay_seconds: float = 0.5
    stream_max_ticks: int = 0  # 0 = run until the browser leaves

    def check(self) -> None:
        """Refuse to start without a real password: there is no default, so none can be guessed."""
        if len(self.password) < MIN_PASSWORD_LENGTH:
            raise ConfigError(
                f"DASHBOARD_PASSWORD must be set to at least {MIN_PASSWORD_LENGTH} characters "
                "(the dashboard shows attack data and can change the decoy, so it has no default password)"
            )
        if self.password.strip().lower() in OBVIOUS_PASSWORDS:
            raise ConfigError("DASHBOARD_PASSWORD is a well-known placeholder; choose your own")
        if self.session_minutes < 1 or self.poll_seconds <= 0:
            raise ConfigError("DASHBOARD_SESSION_MINUTES must be at least 1 and DASHBOARD_POLL_SECONDS positive")
        if not 1 <= self.exemption_default_days <= self.exemption_max_days:
            raise ConfigError("DASHBOARD_EXEMPTION_DAYS must be between 1 and DASHBOARD_EXEMPTION_MAX_DAYS")
        if not self.allowed_hosts:
            raise ConfigError("DASHBOARD_ALLOWED_HOSTS must name at least one host")

    @classmethod
    def from_env(cls) -> "DashboardSettings":
        hosts = os.environ.get("DASHBOARD_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")
        return cls(
            password=os.environ.get("DASHBOARD_PASSWORD", ""),
            sqlite_path=os.environ.get("SQLITE_PATH", "data/mahoraga.db"),
            redis_url=os.environ.get("REDIS_URL", "redis://redis:6379/0"),
            session_minutes=int(os.environ.get("DASHBOARD_SESSION_MINUTES", "60")),
            cookie_secure=os.environ.get("DASHBOARD_COOKIE_SECURE", "false").strip().lower() in ("1", "true", "yes", "on"),
            poll_seconds=float(os.environ.get("DASHBOARD_POLL_SECONDS", "1")),
            allowed_hosts=tuple(h.strip().lower() for h in hosts.split(",") if h.strip()),
            decoy_config_dir=os.environ.get("DASHBOARD_DECOY_CONFIG_DIR", "data/decoy-config"),
            decoy_definition=os.environ.get("DECOY_DEFINITION", "decoy/definitions/juice-shop.yaml"),
            exemption_default_days=int(os.environ.get("DASHBOARD_EXEMPTION_DAYS", "7")),
            exemption_max_days=int(os.environ.get("DASHBOARD_EXEMPTION_MAX_DAYS", "30")),
        )
