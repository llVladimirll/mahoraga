"""Versioned model storage with an atomic switch, so a promotion is never half done.

Layout inside the model folder (``data/models``)::

    pattern.joblib, anomaly.joblib   the original models (what ``python -m brain.train`` wrote)
    versions/1/, versions/2/, ...    one folder per promoted model, written completely first
    current -> versions/N            the link the Gate reads; switched in one atomic step

The original files are never touched, so removing ``current`` is always a way back to them.
"""

import os
import re
import shutil
from pathlib import Path

CURRENT = "current"
VERSIONS = "versions"


class ModelStore:
    """The Wheel's view of the model folder."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    @property
    def versions_dir(self) -> Path:
        return self.root / VERSIONS

    def versions(self) -> list[int]:
        """Promoted versions, oldest first."""
        if not self.versions_dir.is_dir():
            return []
        return sorted(int(p.name) for p in self.versions_dir.iterdir() if re.fullmatch(r"\d+", p.name) and p.is_dir())

    def current_version(self) -> int | None:
        """The version ``current`` points at, or None if the original models are in use."""
        link = self.root / CURRENT
        if not link.is_symlink():
            return None
        match = re.fullmatch(rf"{VERSIONS}/(\d+)", os.readlink(link))
        return int(match.group(1)) if match else None

    def baseline_dir(self) -> Path:
        """The folder holding the models currently in use (the promoted version, or the originals)."""
        current = self.root / CURRENT
        return current if (current / "pattern.joblib").exists() else self.root

    def next_version(self) -> int:
        return max(self.versions(), default=0) + 1

    def stage(self, version: int) -> Path:
        """A new, empty folder to write a candidate into. It becomes a version only when ``commit`` is called."""
        staging = self.versions_dir / f"{version}.partial"
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(parents=True)
        return staging

    def commit(self, version: int) -> Path:
        """Turn a fully written staging folder into version ``version``."""
        final = self.versions_dir / str(version)
        os.replace(self.versions_dir / f"{version}.partial", final)
        return final

    def discard(self, version: int) -> None:
        shutil.rmtree(self.versions_dir / f"{version}.partial", ignore_errors=True)

    def promote(self, version: int) -> None:
        """Switch ``current`` to ``version`` in one atomic step."""
        if version not in self.versions():
            raise ValueError(f"version {version} does not exist")
        self._point_at(f"{VERSIONS}/{version}")

    def rollback(self) -> str:
        """Go back one step: the previous version, or the original models if there is none. Returns what is now in use."""
        current = self.current_version()
        if current is None:
            raise ValueError("the original models are already in use: nothing to roll back to")
        older = [v for v in self.versions() if v < current]
        if older:
            self.promote(older[-1])
            return f"version {older[-1]}"
        (self.root / CURRENT).unlink()
        return "the original models"

    def prune(self, keep: int) -> list[int]:
        """Delete the oldest versions beyond ``keep``, never the one in use. Returns what was deleted."""
        versions, current = self.versions(), self.current_version()
        removable = [v for v in versions[: max(0, len(versions) - keep)] if v != current]
        for version in removable:
            shutil.rmtree(self.versions_dir / str(version), ignore_errors=True)
        return removable

    def _point_at(self, target: str) -> None:
        temporary = self.root / f"{CURRENT}.tmp"
        if temporary.is_symlink() or temporary.exists():
            temporary.unlink()
        temporary.symlink_to(target)  # relative, so it is valid in every container that mounts the folder
        os.replace(temporary, self.root / CURRENT)
