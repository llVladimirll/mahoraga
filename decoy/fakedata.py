"""Fake values for the decoy, drawn from a fixed list of kinds.

A profile names a *kind* (``email``, ``price``, ...) and never calls Faker directly,
so a profile cannot reach anything but the kinds listed here. Emails use reserved
example domains, so the decoy can never contain an address that belongs to a real person.
There is deliberately no card-number or password-hash kind: Exit Guard would block
those responses, and a decoy that cannot answer is no decoy.
"""

import base64
import random
from collections.abc import Callable
from typing import Any

from faker import Faker

Spec = str | dict[str, Any]


class SpecError(ValueError):
    """A fake-value spec that the decoy cannot honour."""


def _price(factory: "FakeFactory", args: dict) -> float:
    low, high = float(args.get("min", 0.99)), float(args.get("max", 99.99))
    return round(factory.rng.uniform(low, high), 2)


def _int(factory: "FakeFactory", args: dict) -> int:
    return factory.rng.randint(int(args.get("min", 0)), int(args.get("max", 100)))


def _token(factory: "FakeFactory", args: dict) -> str:
    """Three base64url segments, shaped like a JWT but carrying nothing."""
    def segment(size: int) -> str:
        raw = bytes(factory.rng.randrange(256) for _ in range(size))
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{segment(24)}.{segment(48)}.{segment(32)}"


def _choice(factory: "FakeFactory", args: dict) -> Any:
    return factory.rng.choice(args["values"])


def _words(factory: "FakeFactory", args: dict) -> str:
    return " ".join(factory.faker.words(int(args.get("count", 2)))).title()


# kind -> (generator, required argument names)
_KINDS: dict[str, tuple[Callable[["FakeFactory", dict], Any], tuple[str, ...]]] = {
    "name": (lambda f, a: f.faker.name(), ()),
    "first_name": (lambda f, a: f.faker.first_name(), ()),
    "last_name": (lambda f, a: f.faker.last_name(), ()),
    "user_name": (lambda f, a: f.faker.user_name(), ()),
    "email": (lambda f, a: f.faker.safe_email(), ()),
    "phone": (lambda f, a: f.faker.phone_number(), ()),
    "address": (lambda f, a: f.faker.street_address(), ()),
    "city": (lambda f, a: f.faker.city(), ()),
    "country": (lambda f, a: f.faker.country(), ()),
    "company": (lambda f, a: f.faker.company(), ()),
    "job": (lambda f, a: f.faker.job(), ()),
    "word": (lambda f, a: f.faker.word(), ()),
    "words": (_words, ()),
    "sentence": (lambda f, a: f.faker.sentence(), ()),
    "text": (lambda f, a: f.faker.paragraph(), ()),
    "url": (lambda f, a: f.faker.url(), ()),
    "ipv4": (lambda f, a: f.faker.ipv4_private(), ()),
    "uuid": (lambda f, a: str(f.faker.uuid4()), ()),
    "image": (lambda f, a: f.faker.file_name(category="image"), ()),
    "date": (lambda f, a: f.faker.date_this_decade().isoformat(), ()),
    "datetime": (lambda f, a: f.faker.date_time_this_decade().isoformat() + "Z", ()),
    "bool": (lambda f, a: f.rng.random() < 0.5, ()),
    "int": (_int, ()),
    "price": (_price, ()),
    "token": (_token, ()),
    "choice": (_choice, ("values",)),
    "const": (lambda f, a: a["value"], ("value",)),
}
KIND_NAMES = frozenset(_KINDS) | {"sequence"}  # "sequence" needs a row number, so it is collection-only


def check_spec(spec: Spec, *, allow_sequence: bool) -> None:
    """Raise ``SpecError`` unless ``spec`` names a known kind with its required arguments."""
    kind, args = _split(spec)
    if kind == "sequence":
        if not allow_sequence:
            raise SpecError("'sequence' is only valid inside a collection")
        return
    if kind not in _KINDS:
        raise SpecError(f"unknown fake kind {kind!r}; choose from {sorted(KIND_NAMES)}")
    missing = [name for name in _KINDS[kind][1] if name not in args]
    if missing:
        raise SpecError(f"kind {kind!r} needs {missing}")
    if kind == "choice" and not (isinstance(args["values"], list) and args["values"]):
        raise SpecError("kind 'choice' needs a non-empty list called 'values'")


def _split(spec: Spec) -> tuple[str, dict]:
    if isinstance(spec, str):
        return spec, {}
    if isinstance(spec, dict) and isinstance(spec.get("kind"), str):
        return spec["kind"], {key: value for key, value in spec.items() if key != "kind"}
    raise SpecError(f"a fake-value spec is a kind name or a mapping with 'kind', got {spec!r}")


class FakeFactory:
    """Produces fake values. The same seed always produces the same sequence."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.faker = Faker("en_US")
        self.faker.seed_instance(seed)

    def make(self, spec: Spec, row_number: int = 0) -> Any:
        """Return one fake value; ``row_number`` feeds ``sequence`` (1-based)."""
        kind, args = _split(spec)
        if kind == "sequence":
            return row_number
        return _KINDS[kind][0](self, args)
