"""Brain: combine the trained models into one verdict per request.

``attack``  - the pattern model is confident this is a known kind of attack.
``unusual`` - not clearly an attack, but unlike normal traffic (anomaly detector).
``normal``  - neither.

Models are loaded from ``data/models`` (never committed). With no usable model
files the Brain simply reports ``normal`` and the fixed rules do the work.
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import joblib

from brain.eyes import request_features, request_text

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


class Brain:
    """Scores requests with a pattern model and an anomaly detector."""

    def __init__(
        self,
        pattern: dict[str, Any] | None = None,
        anomaly: dict[str, Any] | None = None,
        block_threshold: float | None = None,
        anomaly_threshold: float | None = None,
    ) -> None:
        self._pattern = pattern
        self._anomaly = anomaly
        self._block = block_threshold if block_threshold is not None else (pattern or {}).get("block_threshold")
        self._unusual = anomaly_threshold if anomaly_threshold is not None else (anomaly or {}).get("threshold")

    @classmethod
    def load(
        cls, model_dir: str | Path, block_threshold: float | None = None, anomaly_threshold: float | None = None
    ) -> "Brain":
        """Load models from ``model_dir``; anything missing or unreadable is skipped."""
        folder = Path(model_dir)
        pattern = cls._load_bundle(folder / "pattern.joblib", required=("kind", "model", "block_threshold"))
        anomaly = cls._load_bundle(folder / "anomaly.joblib", required=("model", "threshold"))
        if pattern and pattern["kind"] not in ("tfidf-logreg", "random-forest"):
            log.warning("unknown pattern model kind %r; ignoring it", pattern["kind"])
            pattern = None
        if pattern is None and anomaly is None:
            log.warning("no usable models in %s; running on fixed rules only", folder)
        else:
            log.info("brain loaded (pattern=%s, anomaly=%s)", pattern and pattern["kind"], anomaly is not None)
        return cls(pattern, anomaly, block_threshold, anomaly_threshold)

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
        return self._pattern is not None or self._anomaly is not None

    def assess(self, path: str, query: str, body: str) -> Assessment:
        parts = (path[:MAX_PART_CHARS], query[:MAX_PART_CHARS], body[:MAX_PART_CHARS])
        score = self._score_pattern(parts)
        if score is not None and self._block is not None and score >= self._block:
            return Assessment("attack", score)
        if not query and not body and PLAIN_PATH.match(path):
            return Assessment("normal", score)  # too little input to be "unusual"
        anomaly = self._score_anomaly(parts)
        if anomaly is not None and self._unusual is not None and anomaly >= self._unusual:
            return Assessment("unusual", score, anomaly)
        return Assessment("normal", score, anomaly)

    def _score_pattern(self, parts: tuple[str, str, str]) -> float | None:
        if self._pattern is None:
            return None
        model = self._pattern["model"]
        if self._pattern["kind"] == "tfidf-logreg":
            return float(model.predict_proba([request_text(*parts)])[0, 1])
        return float(model.predict_proba([request_features(*parts)])[0, 1])

    def _score_anomaly(self, parts: tuple[str, str, str]) -> float | None:
        if self._anomaly is None:
            return None
        return float(-self._anomaly["model"].score_samples([request_features(*parts)])[0])
