"""A corpus of normal requests, used to prove a candidate rule would not block real users."""

import random

from faker import Faker

from brain import datagen
from wheel.confirm import Sample
from wheel.families import inspection_strings

BENIGN_SEED = 7  # fixed: the same corpus every turn, so a rule's fate does not depend on luck


def synthetic(size: int) -> list[list[str]]:
    """Generated normal traffic (searches, pages, logins, feedback, odd-but-harmless text)."""
    if size <= 0:
        return []
    rng = random.Random(BENIGN_SEED)
    fakes = [Faker(locale) for locale in datagen.LOCALES]
    for index, fake in enumerate(fakes):
        fake.seed_instance(BENIGN_SEED + index * 1000)
    requests = (datagen.make_benign(rng, fakes, "train") for _ in range(size))
    return [inspection_strings(r.path, r.query, r.body) for r in requests]


def from_samples(samples: list[Sample]) -> list[list[str]]:
    """Real (scrubbed) requests that were decoyed but never confirmed hostile."""
    return [inspection_strings(s.path, s.query, s.body) for s in samples]
