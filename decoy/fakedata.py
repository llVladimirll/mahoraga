"""Fake values for the decoy, drawn from a fixed list of kinds.

A definition names a *kind* (``email``, ``float``, ...) and never calls Faker directly, so a
definition cannot reach anything but the kinds listed here. Emails use reserved example
domains, so the decoy can never contain an address that belongs to a real person. There is
deliberately no card-number or password-hash kind: Exit Guard would block those responses.
"""

import base64
import random
import string
from collections.abc import Callable, Mapping
from typing import Any

from faker import Faker
from faker.config import AVAILABLE_LOCALES

DEFAULT_LOCALE = "en_US"
_LOCALIZED = frozenset({"name", "first_name", "last_name", "user_name", "phone", "address", "city",
                        "country", "company", "job", "word", "sentence", "text", "product_name"})


class SpecError(ValueError):
    """A field spec that the decoy cannot honour."""


class FakerPool:
    """One Faker per locale. Building a Faker is slow, so they are built once and reseeded."""

    def __init__(self) -> None:
        self._fakers: dict[str, Faker] = {}

    def get(self, locale: str) -> Faker:
        if locale not in self._fakers:
            self._fakers[locale] = Faker(locale)
        return self._fakers[locale]


class FakeFactory:
    """Produces fake values. The same seed always produces the same sequence of values."""

    def __init__(self, seed: int, pool: FakerPool) -> None:
        self.rng = random.Random(seed)
        self._seed = seed
        self._pool = pool
        self._seeded: set[str] = set()

    def faker(self, locale: str = DEFAULT_LOCALE) -> Faker:
        """The Faker for ``locale``, seeded once for this factory."""
        faker = self._pool.get(locale)
        if locale not in self._seeded:
            faker.seed_instance(self._seed)
            self._seeded.add(locale)
        return faker

    def make(self, kind: str, args: Mapping[str, Any], row_number: int = 0) -> Any:
        """One fake value of ``kind``; ``row_number`` feeds ``sequence`` (1-based)."""
        if kind == "sequence":
            return row_number
        return _KINDS[kind](self, args)


def _locale(args: Mapping[str, Any]) -> str:
    return args.get("locale", DEFAULT_LOCALE)


def _int(factory: FakeFactory, args: Mapping[str, Any]) -> int:
    low, high = args.get("range", (0, 100))
    return factory.rng.randint(int(low), int(high))


def _float(factory: FakeFactory, args: Mapping[str, Any]) -> float:
    low, high = args.get("range", (0, 1000))
    return round(factory.rng.uniform(float(low), float(high)), 2)


def _string(factory: FakeFactory, args: Mapping[str, Any]) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(factory.rng.choices(alphabet, k=factory.rng.randint(6, 12)))


def _product_name(factory: FakeFactory, args: Mapping[str, Any]) -> str:
    return " ".join(factory.faker(_locale(args)).words(2)).title()


def _token(factory: FakeFactory, args: Mapping[str, Any]) -> str:
    """Three base64url segments shaped like a JWT, untracked (see honeytoken.py for tracked ones)."""
    def segment(size: int) -> str:
        return base64.urlsafe_b64encode(bytes(factory.rng.randrange(256) for _ in range(size))).rstrip(b"=").decode()

    return f"{segment(27)}.{segment(48)}.{segment(32)}"


def _simple(method: str) -> Callable[[FakeFactory, Mapping[str, Any]], Any]:
    """A kind that is one Faker call, honouring ``locale``."""
    return lambda factory, args: getattr(factory.faker(_locale(args)), method)()


_KINDS: dict[str, Callable[[FakeFactory, Mapping[str, Any]], Any]] = {
    "int": _int,
    "float": _float,
    "string": _string,
    "bool": lambda f, a: f.rng.random() < 0.5,
    "uuid": lambda f, a: str(f.faker().uuid4()),
    "datetime": lambda f, a: f.faker().date_time_this_decade().isoformat() + "Z",
    "date": lambda f, a: f.faker().date_this_decade().isoformat(),
    "email": lambda f, a: f.faker().safe_email(),
    "ipv4": lambda f, a: f.faker().ipv4_private(),
    "url": lambda f, a: f.faker().url(),
    "image": lambda f, a: f.faker().file_name(category="image"),
    "product_name": _product_name,
    "token": _token,
    "choice": lambda f, a: f.rng.choice(a["values"]),
    "const": lambda f, a: a["value"],
    **{kind: _simple(method) for kind, method in {
        "name": "name", "first_name": "first_name", "last_name": "last_name", "user_name": "user_name",
        "phone": "phone_number", "address": "street_address", "city": "city", "country": "country",
        "company": "company", "job": "job", "word": "word", "sentence": "sentence", "text": "paragraph",
    }.items()},
}
KINDS = frozenset(_KINDS) | {"sequence"}  # "sequence" needs a row number, so it is collection-only
_REQUIRED = {"choice": ("values",), "const": ("value",)}
_ALLOWED = {"int": {"range"}, "float": {"range"}, "choice": {"values"}, "const": {"value"},
            **{kind: {"locale"} for kind in _LOCALIZED}}


def check_value(kind: str, args: Mapping[str, Any], *, allow_sequence: bool) -> None:
    """Raise ``SpecError`` unless ``kind`` is known and ``args`` are valid hints for it."""
    if kind == "sequence":
        if not allow_sequence:
            raise SpecError("'sequence' is only valid inside a collection")
        return
    if kind not in _KINDS:
        raise SpecError(f"unknown type {kind!r}; choose from {sorted(KINDS)}")
    unknown = set(args) - _ALLOWED.get(kind, set())
    if unknown:
        raise SpecError(f"type {kind!r} does not take {sorted(unknown)}")
    missing = [name for name in _REQUIRED.get(kind, ()) if name not in args]
    if missing:
        raise SpecError(f"type {kind!r} needs {missing}")
    if "range" in args:
        _check_range(args["range"])
    if "locale" in args and args["locale"] not in AVAILABLE_LOCALES:
        raise SpecError(f"unknown locale {args['locale']!r}")
    if kind == "choice" and not (isinstance(args["values"], list) and args["values"]):
        raise SpecError("type 'choice' needs a non-empty list called 'values'")


def _check_range(value: Any) -> None:
    numbers = isinstance(value, list) and len(value) == 2 and all(
        isinstance(n, (int, float)) and not isinstance(n, bool) for n in value)
    if not numbers or value[0] > value[1]:
        raise SpecError(f"range must be [min, max] with min <= max, got {value!r}")
