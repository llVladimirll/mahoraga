"""Which decoy definition is live, and picking up a new one without a restart.

The dashboard saves an edited definition as ``active.yaml`` in a runtime directory (see
``dashboard/decoy_store.py``). The decoy and the Gate only *read* that directory. Both use
the same small helper, ``Reloader``, so they agree on the rules:

* the definition shipped in the repository is the fallback, used when there is no runtime
  file or it cannot be loaded at startup;
* the file is looked at at most every few seconds, and only reloaded when it really changed
  (inode, modification time or size);
* a new definition is built completely before it replaces the old one, and if it fails to
  load, the old one keeps running (and the failure is logged once, not on every request);
* a reader never writes anything.

Standard library only: the Gate image includes this file but not the fake-data generator.
"""

import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Generic, TypeVar

ACTIVE_NAME = "active.yaml"
CHECK_EVERY_SECONDS = 3.0
MAX_RUNTIME_BYTES = 256_000  # the same cap the validator enforces

T = TypeVar("T")
Signature = tuple[int, int, int]  # inode, modification time (ns), size

log = logging.getLogger("decoy.runtime")


def runtime_file(runtime_dir: Path | None) -> Path | None:
    """The runtime definition if there is a usable one: a plain file of a sane size, never a symlink."""
    if runtime_dir is None:
        return None
    path = Path(runtime_dir) / ACTIVE_NAME
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_RUNTIME_BYTES:
            return None
    except OSError:
        return None
    return path


def signature(path: Path | None) -> Signature | None:
    """Changes whenever the file is replaced or rewritten; None if it is not there."""
    if path is None:
        return None
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_ino, info.st_mtime_ns, info.st_size


class Reloader(Generic[T]):
    """Holds the object built from the live definition and rebuilds it when the file changes."""

    def __init__(
        self,
        shipped: Path | None,
        runtime_dir: Path | None,
        build: Callable[[Path], T],
        *,
        interval: float = CHECK_EVERY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        label: str = "decoy definition",
    ) -> None:
        self._shipped = shipped
        self._runtime_dir = runtime_dir
        self._build = build
        self._interval = interval
        self._clock = clock
        self._label = label
        self._seen: Signature | None = None  # the runtime file's signature when we last tried it
        self._next_check = 0.0
        self.source: Path | None = None
        self.value: T = self._first_load()

    def _first_load(self) -> T:
        """Startup: the runtime file if it loads, otherwise the shipped one. A broken file must not stop the service."""
        runtime = runtime_file(self._runtime_dir)
        self._seen = signature(runtime)
        if runtime is not None:
            try:
                value = self._build(runtime)
                self.source = runtime
                log.info("%s loaded from %s", self._label, runtime)
                return value
            except Exception as error:  # noqa: BLE001  (any failure means "fall back")
                log.warning("%s: %s is not usable (%s); using the shipped definition", self._label, runtime, error)
        if self._shipped is None:
            raise RuntimeError(f"no usable {self._label}")
        self.source = self._shipped
        return self._build(self._shipped)

    def current(self) -> T:
        """The live object, after a look at the file if the last look was a few seconds ago."""
        now = self._clock()
        if now >= self._next_check:
            self._next_check = now + self._interval
            self._refresh()
        return self.value

    def _refresh(self) -> None:
        runtime = runtime_file(self._runtime_dir)
        current = signature(runtime)
        if current == self._seen:
            return
        self._seen = current  # remember it either way, so a broken file is reported once
        if runtime is None:
            if self.source != self._shipped and self._shipped is not None:
                self._swap(self._shipped, "the runtime definition was removed; back to the shipped one")
            return
        self._swap(runtime, "reloaded")

    def _swap(self, path: Path, message: str) -> None:
        try:
            value = self._build(path)
        except Exception as error:  # noqa: BLE001
            log.warning("%s: %s changed but cannot be loaded (%s); keeping the previous one", self._label, path, error)
            return
        self.value = value
        self.source = path
        log.info("%s: %s (%s)", self._label, message, path)


def runtime_dir_from(value: str | None) -> Path | None:
    """The runtime directory from a setting; an empty value switches hot reload off."""
    return Path(value) if value else None


__all__ = ["ACTIVE_NAME", "Reloader", "runtime_dir_from", "runtime_file", "signature"]
