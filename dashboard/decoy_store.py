"""Saved decoy definitions: numbered versions, and the one the decoy and the Gate are following.

Layout of the runtime directory (written only by the dashboard; the decoy and the Gate read it)::

    active.yaml          the live definition (what ``decoy.runtime`` follows)
    history.json         every version: number, time, note, checksum, and which one is active
    versions/0001.yaml   each saved version, never edited afterwards

History is append-only: a rollback saves the old text again as a *new* version, so nothing is
ever lost and the numbers only go up. ``active.yaml`` is replaced atomically (a temporary file
moved over it), so a reader never sees half a file.

``base_version`` is optimistic concurrency: an editor says which version it started from, and a
save from a stale editor is refused instead of silently overwriting someone else's change.
"""

import fcntl
import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from decoy.runtime import ACTIVE_NAME

HISTORY_NAME = "history.json"
VERSIONS_DIR = "versions"
KEEP_VERSIONS = 50
MAX_NOTE_CHARS = 200
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class StoreUnavailable(RuntimeError):
    """The runtime directory cannot be used (missing, not writable, or damaged)."""


class Conflict(RuntimeError):
    """The definition changed since the editor loaded it."""

    def __init__(self, current: int) -> None:
        super().__init__(f"the definition is now at version {current}; reload before saving")
        self.current = current


class UnknownVersion(KeyError):
    """There is no such saved version."""


@dataclass(frozen=True)
class VersionInfo:
    version: int
    at: str
    note: str
    sha256: str
    bytes: int
    rollback_of: int | None = None

    def as_dict(self) -> dict:
        return {"version": self.version, "at": self.at, "note": self.note, "sha256": self.sha256, "bytes": self.bytes,
                "rollback_of": self.rollback_of}


def clean_note(note: str | None) -> str:
    """A one-line label: control characters (newlines included) become spaces, and it is kept short."""
    return _CONTROL.sub(" ", note or "").strip()[:MAX_NOTE_CHARS]


class DecoyConfigStore:
    """Reads and writes the runtime directory. One instance per dashboard process."""

    def __init__(self, directory: Path, clock=lambda: datetime.now(timezone.utc)) -> None:
        self._dir = Path(directory)
        self._clock = clock
        self._thread_lock = threading.Lock()

    # --- reading ---------------------------------------------------------------------------

    @property
    def directory(self) -> Path:
        return self._dir

    def writable(self) -> bool:
        return self._dir.is_dir() and os.access(self._dir, os.W_OK | os.X_OK)

    def current_version(self) -> int:
        """The active version number; 0 when nothing has been saved yet (the shipped definition is live)."""
        history = self._read_history()
        return int(history["active"]) if history["versions"] else 0

    def active_text(self) -> str | None:
        """The text of the live runtime definition, or None if only the shipped one is live."""
        history = self._read_history()
        if not history["versions"]:
            return None
        return self.read_version(int(history["active"]))

    def versions(self) -> list[VersionInfo]:
        """Newest first."""
        history = self._read_history()
        return [VersionInfo(**entry) for entry in sorted(history["versions"], key=lambda e: -e["version"])]

    def read_version(self, number: int) -> str:
        if not any(entry["version"] == number for entry in self._read_history()["versions"]):
            raise UnknownVersion(number)
        try:
            return (self._dir / VERSIONS_DIR / f"{number:04d}.yaml").read_text(encoding="utf-8")
        except OSError as error:
            raise UnknownVersion(number) from error

    # --- writing ---------------------------------------------------------------------------

    def save(self, text: str, note: str = "", *, base_version: int, rollback_of: int | None = None) -> VersionInfo:
        """Save ``text`` as the next version and make it live. The caller has already validated it."""
        with self._locked():
            self._repair()
            history = self._read_history()
            current = int(history["active"]) if history["versions"] else 0
            if base_version != current:
                raise Conflict(current)
            number = max((e["version"] for e in history["versions"]), default=0) + 1
            data = text.encode("utf-8")
            info = VersionInfo(number, self._clock().isoformat(timespec="seconds"), clean_note(note),
                               hashlib.sha256(data).hexdigest(), len(data), rollback_of)
            self._write_atomic(self._dir / VERSIONS_DIR / f"{number:04d}.yaml", data)
            history["versions"].append(info.as_dict())
            history["active"] = number
            self._prune(history)
            self._write_atomic(self._dir / HISTORY_NAME, json.dumps(history, indent=1).encode())
            self._write_atomic(self._dir / ACTIVE_NAME, data)  # last: this is what the decoy and the Gate notice
            return info

    def rollback(self, number: int, *, base_version: int) -> VersionInfo:
        """Make an old version live again, as a new version."""
        text = self.read_version(number)
        return self.save(text, f"rollback to version {number}", base_version=base_version, rollback_of=number)

    def repair(self) -> bool:
        """Make ``active.yaml`` agree with the history, if a crash left them apart. True if it had to rewrite it.

        Run when the dashboard starts: until then the decoy and the Gate would keep following a stale file.
        """
        with self._locked():
            return self._repair()

    # --- internals -------------------------------------------------------------------------

    def _locked(self):
        store = self

        class Guard:
            def __enter__(self_inner):
                if not store.writable():
                    raise StoreUnavailable(
                        f"{store._dir} is missing or not writable; create it and give the dashboard user access "
                        "(see the README: mkdir -p data/decoy-config && chown 10003 data/decoy-config)")
                store._thread_lock.acquire()
                (store._dir / VERSIONS_DIR).mkdir(exist_ok=True)
                self_inner.handle = open(store._dir / ".lock", "a")
                fcntl.flock(self_inner.handle, fcntl.LOCK_EX)
                return self_inner

            def __exit__(self_inner, *exc):
                fcntl.flock(self_inner.handle, fcntl.LOCK_UN)
                self_inner.handle.close()
                store._thread_lock.release()

        return Guard()

    def _read_history(self) -> dict:
        path = self._dir / HISTORY_NAME
        try:
            history = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"active": 0, "versions": []}
        except (OSError, ValueError) as error:
            raise StoreUnavailable(f"{path} is damaged: {error}") from error
        if not isinstance(history, dict) or not isinstance(history.get("versions"), list) or "active" not in history:
            raise StoreUnavailable(f"{path} is damaged: unexpected structure")
        return history

    def _repair(self) -> bool:
        """A crash between writing the history and replacing active.yaml leaves them disagreeing: history wins."""
        history = self._read_history()
        if not history["versions"]:
            return False
        wanted = self.read_version(int(history["active"])).encode("utf-8")
        try:
            have = (self._dir / ACTIVE_NAME).read_bytes()
        except OSError:
            have = None
        if have == wanted:
            return False
        self._write_atomic(self._dir / ACTIVE_NAME, wanted)
        return True

    def _prune(self, history: dict) -> None:
        """Keep the newest versions (and always the active one); older files are deleted."""
        entries = sorted(history["versions"], key=lambda e: -e["version"])
        for entry in entries[KEEP_VERSIONS:]:
            if entry["version"] != history["active"]:
                (self._dir / VERSIONS_DIR / f"{entry['version']:04d}.yaml").unlink(missing_ok=True)
                history["versions"].remove(entry)

    @staticmethod
    def _write_atomic(path: Path, data: bytes) -> None:
        temp = path.with_name(f".{path.name}.tmp")
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
