"""Exit Guard: decide whether a response may leave the Gate."""

from dataclasses import dataclass

from exit_guard import detectors

# Responses of these types are scanned and size-checked. Static files
# (js, css, images, fonts, downloads) are skipped on purpose.
SCANNED_SUBTYPES = ("json", "html", "xml", "plain")


@dataclass(frozen=True)
class GuardLimits:
    """Thresholds, set through environment variables."""

    max_bytes: int = 2_000_000
    bulk_rows: int = 150
    max_emails: int = 15


class ExitGuard:
    """Inspects response bodies for data leaks."""

    def __init__(self, limits: GuardLimits) -> None:
        self._limits = limits

    def inspect(self, content_type: str, body: bytes) -> str | None:
        """Return the rule id of the first leak found, or None if clean."""
        if not body or not self._is_scanned(content_type):
            return None
        if len(body) > self._limits.max_bytes:
            return "exit-guard:oversize"

        text = body.decode("utf-8", errors="ignore")
        if "json" in content_type.lower() and detectors.count_rows(text) > self._limits.bulk_rows:
            return "exit-guard:bulk-rows"
        if detectors.has_password_hash(text):
            return "exit-guard:password-hash"
        if detectors.has_card_number(text):
            return "exit-guard:card-number"
        if detectors.count_emails(text) > self._limits.max_emails:
            return "exit-guard:emails"
        return None

    @staticmethod
    def _is_scanned(content_type: str) -> bool:
        media_type = content_type.split(";")[0].strip().lower()
        return any(subtype in media_type for subtype in SCANNED_SUBTYPES)
