"""Group confirmed samples into attack families: requests that are variations of one another."""

import re

from sklearn.cluster import AgglomerativeClustering
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import pairwise_distances

from brain.eyes import body_parts, normalise
from wheel.confirm import Sample

MAX_CHARS = 2_000  # a request's text is cut here: families are decided by how it starts
# The Gate scrubs personal data into these markers; they carry no attack information.
_PLACEHOLDER = re.compile(r"\[(?:redacted|email|token|hex|number)\]")
_PLAIN_PATH = re.compile(r"^[A-Za-z0-9/_.\-]*$")


def inspection_strings(path: str, query: str, body: str) -> list[str]:
    """The strings the Gate inspects for a request (path, query, each body value), normalised the same way."""
    parts = [path, query, *body_parts(body)]
    cleaned = (normalise(part[:MAX_CHARS]) for part in parts)
    return [text for text in (_PLACEHOLDER.sub(" ", c).strip() for c in cleaned) if text]


def has_payload(sample: Sample) -> bool:
    """Does the request carry any input an attack could hide in?

    A plain path with no query and no body (a page or API listing the attacker browsed) is
    reconnaissance, not an attack payload, and must never become a rule.
    """
    return bool(sample.query or sample.body) or not _PLAIN_PATH.match(sample.path)


def cluster(samples: list[Sample], distance: float) -> list[list[Sample]]:
    """Split samples into families by character n-gram similarity. The number of families is not preset."""
    if len(samples) < 2:
        return [[sample] for sample in samples]
    texts = [" ".join(inspection_strings(s.path, s.query, s.body)) for s in samples]
    try:
        vectors = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), sublinear_tf=True).fit_transform(texts)
    except ValueError:  # nothing left to compare after cleaning
        return [[sample] for sample in samples]
    labels = AgglomerativeClustering(
        n_clusters=None, metric="precomputed", linkage="average", distance_threshold=distance,
    ).fit_predict(pairwise_distances(vectors, metric="cosine"))
    families: dict[int, list[Sample]] = {}
    for sample, label in zip(samples, labels):
        families.setdefault(int(label), []).append(sample)
    return sorted(families.values(), key=len, reverse=True)
