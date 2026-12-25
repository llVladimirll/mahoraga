"""Structured (JSON-lines) access log for the Gate.

Only metadata is logged. Bodies, cookies and Authorization headers never are.
"""

import json
import logging
import sys
from datetime import datetime, timezone

LOGGER_NAME = "gate.access"


def setup_logging(level: str = "INFO", log_file: str | None = None) -> logging.Logger:
    """Configure the access logger: stdout always, plus a file if given."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    logger.handlers.clear()
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    for handler in handlers:
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    # Application messages (Brain loading, fail-open warnings) use the "gate" logger family.
    app_logger = logging.getLogger("gate")
    app_logger.setLevel(level)
    if not app_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        app_logger.addHandler(handler)
    return logger


def log_request(
    *,
    client_ip: str,
    method: str,
    path: str,
    query: str,
    status: int,
    latency_ms: float,
    request_bytes: int,
    response_bytes: int,
    route: str = "app",
) -> None:
    """Emit one JSON log line describing a proxied request."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "client_ip": client_ip,
        "method": method,
        "path": path,
        "query": query,
        "status": status,
        "latency_ms": round(latency_ms, 2),
        "request_bytes": request_bytes,
        "response_bytes": response_bytes,
        "route": route,  # app, decoy or blocked
    }
    logging.getLogger(LOGGER_NAME).info(json.dumps(record))
