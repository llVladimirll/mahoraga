"""Brain: combine the trained models into one verdict per request.

``attack``  - the pattern model is confident this is a known kind of attack.
``unusual`` - not clearly an attack, but unlike normal traffic (anomaly detector).
``normal``  - neither.

Models are loaded from ``data/models`` (never committed). With no usable model
files the Brain simply reports ``normal`` and the fixed rules do the work.

A second stage can overrule the pattern model. When ``data/models/profile.json`` exists (learned from scripted
shop visitors, see ``brain.profile``), a flag in the uncertain band is withdrawn if every field of the request
looks like what that field normally holds AND the danger signals in ``brain.guard`` find nothing. The first
stage can then stay sensitive (it catches more unseen attacks) while the second removes the false alarms.
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import joblib

from brain.eyes import request_features, request_text
from brain.guard import request_danger
from brain.profile import Profile

log = logging.getLogger("gate.brain")

# A plain path with no query and no body gives an attacker nothing to hide in.
PLAIN_PATH = re.compile(r"^[A-Za-z0-9/_.\-]*$")
MAX_PART_CHARS = 8_000  # models only need the start of very long fields
Verdict = Literal["normal", "unusual", "attack"]


@dataclass(frozen=True)
class Assessment:
    """What the Brain thinks of one request."""

    verdict: Verdict
    score: float | None = None  # pattern model: probability of attack
    anomaly: float | None = None  # anomaly detector: higher = more unusual
    vetoed: bool = False  # the pattern model flagged it, and the profile stage withdrew the flag


DEFAULT_CONFIDENT = 0.9  # a pattern score at or above this is never withdrawn (the Gate passes its own setting)
MIN_TIGHTENING = 0.8  # thresholds are never lowered below this share of their normal value
CURRENT = "current"  # a version folder (or link to one) the Wheel promoted models into
KINDS = ("tfidf-logreg", "random-forest")
PROFILE_FILE = "profile.json"


@dataclass(frozen=True)
class _Models:
    """Everything the Brain scores with. Replaced as a whole, so a swap is never half done."""

    pattern: dict[str, Any] | None = None
    anomaly: dict[str, Any] | None = None
    block: float | None = None
    unusual: float | None = None
    profile: Profile | None = None


def models_folder(model_dir: str | Path) -> Path:
    """The folder models are read from: ``<model_dir>/current`` once the Wheel has promoted one, else ``model_dir``."""
    folder = Path(model_dir)
    promoted = folder / CURRENT
    return promoted if (promoted / "pattern.joblib").exists() else folder


class Brain:
    """Scores requests with a pattern model and an anomaly detector."""

    def __init__(
        self,
        pattern: dict[str, Any] | None = None,
        anomaly: dict[str, Any] | None = None,
        block_threshold: float | None = None,
        anomaly_threshold: float | None = None,
    ) -> None:
        self._overrides = (block_threshold, anomaly_threshold)
        self._models = self._snapshot(pattern, anomaly)
        self._source: Path | None = None  # set by load(), so reload_if_changed() knows where to look
        self._signature: tuple | None = None

    def _snapshot(
        self, pattern: dict[str, Any] | None, anomaly: dict[str, Any] | None, profile: Profile | None = None
    ) -> _Models:
        block, unusual = self._overrides
        return _Models(
            pattern, anomaly,
            block if block is not None else (pattern or {}).get("block_threshold"),
            unusual if unusual is not None else (anomaly or {}).get("threshold"),
            profile,
        )

    @classmethod
    def load(
        cls, model_dir: str | Path, block_threshold: float | None = None, anomaly_threshold: float | None = None
    ) -> "Brain":
        """Load models from ``model_dir``; anything missing or unreadable is skipped."""
        brain = cls(None, None, block_threshold, anomaly_threshold)
        brain._source = Path(model_dir)
        pattern, anomaly = cls._read(models_folder(model_dir))
        brain._models = brain._snapshot(pattern, anomaly, cls._read_profile(model_dir))
        brain._signature = cls._signature_of(model_dir)
        return brain

    @staticmethod
    def _read_profile(model_dir: str | Path) -> Profile | None:
        """The per-field profile next to the models, or None. A missing or unreadable one only turns the veto off."""
        path = Path(model_dir) / PROFILE_FILE
        if not path.exists():
            return None
        try:
            return Profile.load(path)
        except Exception as error:  # a bad profile must never stop the Gate
            log.warning("could not load %s (%s); the veto stays off", path.name, error)
            return None

    @classmethod
    def _read(cls, folder: Path) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        pattern = cls._load_bundle(folder / "pattern.joblib", required=("kind", "model", "block_threshold"))
        anomaly = cls._load_bundle(folder / "anomaly.joblib", required=("model", "threshold"))
        if pattern and pattern["kind"] not in KINDS:
            log.warning("unknown pattern model kind %r; ignoring it", pattern["kind"])
            pattern = None
        if pattern is None and anomaly is None:
            log.warning("no usable models in %s; running on fixed rules only", folder)
        else:
            log.info("brain loaded from %s (pattern=%s, anomaly=%s)", folder, pattern and pattern["kind"], anomaly is not None)
        return pattern, anomaly

    @staticmethod
    def _signature_of(model_dir: str | Path) -> tuple:
        """Identifies the model files in use: which folder, and each file's modification time and size."""
        folder = models_folder(model_dir)
        parts: list[Any] = [str(folder.resolve())]
        for path in (folder / "pattern.joblib", folder / "anomaly.joblib", Path(model_dir) / PROFILE_FILE):
            try:
                stat = path.stat()
                parts.append((stat.st_mtime_ns, stat.st_size))
            except OSError:
                parts.append(None)
        return tuple(parts)

    def reload_if_changed(self) -> bool:
        """Pick up newly promoted models. Returns True if the models in use were replaced.

        A new pattern model that cannot be read never replaces a working one: the Wheel
        writes whole versions and then switches to them, so a half-written file is not expected,
        but a broken one must not take the model away.
        """
        if self._source is None:
            return False
        signature = self._signature_of(self._source)
        if signature == self._signature:
            return False
        pattern, anomaly = self._read(models_folder(self._source))
        current = self._models
        if pattern is None and current.pattern is not None:
            log.warning("the new pattern model is unusable; keeping the one in use")
            self._signature = signature  # do not retry the same broken files on every check
            return False
        self._models = self._snapshot(pattern, anomaly if anomaly is not None else current.anomaly,
                                      self._read_profile(self._source))
        self._signature = signature
        log.info("brain reloaded: new models in use")
        return True

    @staticmethod
    def _load_bundle(path: Path, required: tuple[str, ...]) -> dict[str, Any] | None:
        if not path.exists():
            return None
        try:
            bundle = joblib.load(path)
            if not all(key in bundle for key in required):
                raise ValueError("missing keys")
            return bundle
        except Exception as error:  # a bad model file must never stop the Gate
            log.warning("could not load %s (%s); skipping it", path.name, error)
            return None

    @property
    def loaded(self) -> bool:
        return self._models.pattern is not None or self._models.anomaly is not None

    def assess(
        self, path: str, query: str, body: str, tighten: float = 1.0, *,
        method: str | None = None, confident: float = DEFAULT_CONFIDENT,
    ) -> Assessment:
        """Score a request. ``tighten`` below 1 lowers both thresholds (the firewall is on alert).

        It is clamped to [MIN_TIGHTENING, 1]: raising the alarm can make the Brain somewhat
        stricter, never wildly so, and never more lenient than normal.

        Pass ``method`` to allow the profile stage to withdraw an uncertain flag (see ``_vetoed``).
        """
        models = self._models  # one snapshot for the whole call, even if a reload happens meanwhile
        tighten = min(1.0, max(MIN_TIGHTENING, tighten))
        parts = (path[:MAX_PART_CHARS], query[:MAX_PART_CHARS], body[:MAX_PART_CHARS])
        score = self._score_pattern(models, parts)
        if score is not None and models.block is not None and score >= models.block * tighten:
            if self._vetoed(models, method, path, query, body, score, tighten, confident):
                return Assessment("normal", score, vetoed=True)
            return Assessment("attack", score)
        if not query and not body and PLAIN_PATH.match(path):
            return Assessment("normal", score)  # too little input to be "unusual"
        anomaly = self._score_anomaly(models, parts)
        if anomaly is not None and models.unusual is not None and anomaly >= models.unusual * tighten:
            return Assessment("unusual", score, anomaly)
        return Assessment("normal", score, anomaly)

    @staticmethod
    def _vetoed(
        models: _Models, method: str | None, path: str, query: str, body: str,
        score: float, tighten: float, confident: float,
    ) -> bool:
        """May the profile stage withdraw this flag? Only when every one of these holds:

        * there is a profile, and the caller said which method this was
        * the firewall is calm (on alert nothing is withdrawn)
        * the pattern model is not confident (a confident flag always stands)
        * every field of the request is the kind of value its endpoint normally takes
        * the danger signals find nothing in it
        """
        if models.profile is None or method is None or tighten < 1.0 or score >= confident:
            return False
        try:
            if not models.profile.check(method, path, query, body).normal_shaped:
                return False
            return not request_danger(path, query, body)
        except Exception:  # whatever goes wrong, the flag stands
            log.exception("profile check failed; the flag stands")
            return False

    @staticmethod
    def _score_pattern(models: _Models, parts: tuple[str, str, str]) -> float | None:
        if models.pattern is None:
            return None
        model = models.pattern["model"]
        if models.pattern["kind"] == "tfidf-logreg":
            return float(model.predict_proba([request_text(*parts)])[0, 1])
        return float(model.predict_proba([request_features(*parts)])[0, 1])

    @staticmethod
    def _score_anomaly(models: _Models, parts: tuple[str, str, str]) -> float | None:
        if models.anomaly is None:
            return None
        return float(-models.anomaly["model"].score_samples([request_features(*parts)])[0])
