"""The per-install secret key.

Trap paths and honeytokens must be different on every install, so they are derived from a
random key created the first time the Gate starts. The key lives in ``data/`` (never in git).
The decoy only reads it; if it could create it, it would have to write to disk.
"""

import os
import secrets
import time
from pathlib import Path

KEY_BYTES = 32


class InstallKeyError(RuntimeError):
    """The key file is missing, unreadable or malformed."""


def load_or_create_key(path: Path) -> bytes:
    """Return the install key, creating it (mode 0600) if no one has yet.

    Safe when several processes start together: the file is created with ``O_EXCL``, so
    exactly one of them writes it and the others read what it wrote.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return read_key(path, wait_seconds=5)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(secrets.token_hex(KEY_BYTES) + "\n")
    return read_key(path)


def read_key(path: Path, wait_seconds: float = 0) -> bytes:
    """Read the key, waiting up to ``wait_seconds`` for another process to create it."""
    deadline = time.monotonic() + wait_seconds
    while True:
        key = _try_read(path)
        if key is not None:
            return key
        if time.monotonic() >= deadline:
            raise InstallKeyError(f"install key not found at {path}; start the Gate first, it creates it")
        time.sleep(0.25)


def _try_read(path: Path) -> bytes | None:
    """The key, or None if the file is missing or still being written."""
    try:
        text = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as error:
        raise InstallKeyError(f"cannot read install key {path}: {error}") from error
    if len(text) < KEY_BYTES * 2:  # created but not fully written yet
        return None
    try:
        key = bytes.fromhex(text)
    except ValueError as error:
        raise InstallKeyError(f"install key {path} is not hexadecimal") from error
    if len(key) != KEY_BYTES:
        raise InstallKeyError(f"install key {path} must be {KEY_BYTES} bytes")
    return key
