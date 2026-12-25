"""Per-field profiles of normal traffic: what each parameter of each endpoint usually looks like.

A pattern model asks "does this text resemble attack text?". That question has no good answer for
`password reset help` or an administrator's password, because attack text and unusual normal text overlap.
A profile asks a different one: "is this the kind of value this parameter takes?". A login `email` is an
address, a `password` is an opaque secret, a product id is a number, and a search box takes plain words with
ordinary punctuation. A value that fits its field is much less likely to be an attack than one that does not.

What it keeps. Shapes and counts only: the kind of each field, its length range and which punctuation it has
been seen to contain. It never stores what a user typed, with one exception: a field that takes only a handful
of short, non-secret values (a sort order, say) keeps that list. So a profile is safe to look at and cannot
leak a password, but it is still derived from your traffic and lives in ``data/``, not in git.

What it is for. ``Profile.check`` returns the ways a request departs from its endpoint's normal shape. An
empty answer means "shaped like normal traffic", which a later stage may use to overrule a pattern model's
guess. It is evidence of shape, not of safety: an attack written in plain words fits a plain-words field, so a
profile is never used alone.
"""

import html
import json
import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote

from brain.eyes import normalise_detailed

VERSION = 1
MIN_SAMPLES = 5  # a field seen fewer times than this is not profiled: too little to call it normal
MAX_FIELDS = 200  # more fields than any real request has: refuse to look at it as a form
MAX_DEPTH = 8
MAX_VALUES_KEPT = 5000  # per field, while learning

# Punctuation that ordinary writing is full of. Everything else (< > { } [ ] | \ $ = ^ ` ~) makes text look like
# code, and is accepted in a field only if that field has been seen to contain it.
PROSE_PUNCTUATION = frozenset(".,!?:;'\"()-/&@#%+*_")
# Fields that hold something the user keeps private. "author" is a name, not "auth", so the pattern is spelled out.
SECRET_NAME = re.compile(r"pass|pwd|secret|token|authorization|api[_-]?key|answer|^current$|^new$|repeat", re.IGNORECASE)
# Fields people type free text into. Their few distinct values early on say nothing about what they may hold later.
FREE_TEXT_NAME = re.compile(r"^(q|query|search|keyword|term|comment|message|text|title|name|description|review|feedback|body|note)s?$",
                            re.IGNORECASE)
ENUM_MIN_SAMPLES = 100  # a field is a fixed choice only after many requests that used few, short values
ENUM_MAX_VALUES = 12
PROSE_FLOOR = 300  # a free-text field is never "too long" below this, whatever the recorded visitors happened to type
EMAIL = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+")
NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
TOKEN = re.compile(r"[A-Za-z0-9_.~-]{6,128}")
_DIGITS = re.compile(r"\d+")
_HEX_ID = re.compile(r"[0-9a-fA-F]{8,}(?:-[0-9a-fA-F]+)*")
_ORDER_ID = re.compile(r"\d+-[0-9a-fA-F]{8,}")

KINDS = ("empty", "number", "email", "secret", "enum", "token", "json", "prose")


@dataclass(frozen=True)
class Observed:
    """One request that was seen to be normal."""

    method: str
    path: str
    query: str = ""
    body: str = ""


@dataclass
class FieldProfile:
    kind: str
    samples: int
    max_len: int
    p99_len: int
    chars: dict[str, int] = field(default_factory=dict)  # punctuation and symbols seen, with counts (prose only)
    values: list[str] | None = None  # only for a small, non-secret enum

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass(frozen=True)
class Check:
    """How one request compares with its endpoint's profile."""

    known: bool
    deviations: tuple[str, ...] = ()

    @property
    def normal_shaped(self) -> bool:
        """True only for a request to a profiled endpoint whose every field fits its field's profile."""
        return self.known and not self.deviations


# --- reading a request ---------------------------------------------------------------------------

def path_template(path: str) -> tuple[str, list[tuple[str, str]]]:
    """``/rest/products/12/reviews`` -> (``/rest/products/{n}/reviews``, [(``2``... , ``12``)]).

    Segments that are numbers or long hex identifiers are variable; they become fields named by position.
    """
    segments, variables = path.split("/"), []
    for index, raw in enumerate(segments):
        value = unquote(raw)
        if _DIGITS.fullmatch(value):
            segments[index] = "{n}"
        elif _HEX_ID.fullmatch(value) or _ORDER_ID.fullmatch(value):
            segments[index] = "{id}"
        else:
            continue
        variables.append((str(index), value))
    return "/".join(segments), variables


def _flatten(document: Any, prefix: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    if depth > MAX_DEPTH:
        raise ValueError("too deep")
    if isinstance(document, dict):
        for key, value in document.items():
            yield from _flatten(value, f"{prefix}.{key}" if prefix else str(key), depth + 1)
    elif isinstance(document, list):
        for value in document:
            yield from _flatten(value, f"{prefix}[]", depth + 1)
    elif isinstance(document, bool):
        yield prefix, "true" if document else "false"
    elif document is None:
        yield prefix, ""
    else:
        yield prefix, str(document)


def fields_of(path: str, query: str, body: str) -> tuple[str, list[tuple[str, str, str]]]:
    """The endpoint template and every ``(location, name, value)`` a request carries.

    Raises ``ValueError`` for a request too complex to read as fields (the caller treats that as a deviation).
    """
    template, variables = path_template(path)
    found = [("path", name, value) for name, value in variables]
    found += [("query", name, value) for name, value in parse_qsl(query, keep_blank_values=True)]
    if body.strip():
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            document = None
        if isinstance(document, (dict, list)):
            found += [("json", name, value) for name, value in _flatten(document)]
        elif "=" in body and "\n" not in body.strip():
            found += [("form", name, value) for name, value in parse_qsl(body, keep_blank_values=True)]
        else:
            found.append(("raw", "", body))
    if len(found) > MAX_FIELDS:
        raise ValueError("too many fields")
    return template, found


# --- learning ------------------------------------------------------------------------------------

def _quantile(sorted_lengths: list[int], q: float) -> int:
    return sorted_lengths[min(len(sorted_lengths) - 1, int(q * len(sorted_lengths)))]


def _is_json_object(text: str) -> bool:
    if not text or text[0] not in "{[":
        return False
    try:
        return isinstance(json.loads(text), (dict, list))
    except (ValueError, RecursionError):
        return False


def infer(name: str, values: list[str]) -> FieldProfile:
    """Decide what kind of field this is from the values seen in it, and summarise their shape."""
    lengths = sorted(len(v) for v in values)
    share = lambda test: sum(1 for v in values if test(v)) / len(values)  # noqa: E731
    base = dict(samples=len(values), max_len=lengths[-1], p99_len=_quantile(lengths, 0.99))
    if all(v == "" for v in values):
        return FieldProfile("empty", **base)
    if SECRET_NAME.search(name):
        return FieldProfile("secret", **base)
    if share(lambda v: NUMBER.fullmatch(v) is not None) >= 0.98:
        return FieldProfile("number", **base)
    if share(lambda v: EMAIL.fullmatch(v) is not None) >= 0.9:
        return FieldProfile("email", **base)
    if share(_is_json_object) >= 0.9:
        return FieldProfile("json", **base)
    distinct = sorted(set(values))
    if (len(values) >= ENUM_MIN_SAMPLES and len(distinct) <= ENUM_MAX_VALUES and len(distinct) <= len(values) / 10
            and all(len(v) <= 20 for v in distinct) and not FREE_TEXT_NAME.match(name)):
        return FieldProfile("enum", values=distinct, **base)
    if share(lambda v: TOKEN.fullmatch(v) is not None and any(c.isdigit() for c in v)) >= 0.7:
        return FieldProfile("token", **base)
    chars = Counter(c for v in values for c in v if not (c.isalnum() or c.isspace()))
    return FieldProfile("prose", chars=dict(chars), **base)


# --- checking ------------------------------------------------------------------------------------

def _still_encoded(value: str) -> bool:
    """True if the value would decode into something else: it was parsed once already, so this is a second layer.

    A bare ``+`` is not a layer (``c++`` is a word); ``%41`` and ``&amp;`` are.
    """
    return unquote(value) != value or html.unescape(value) != value


def _price(value: str, index: int) -> bool:
    """A dollar sign in front of a digit is a price (``$19.99``); anywhere else it is shell or template syntax."""
    return value[index] == "$" and value[index + 1:index + 2].isdigit()


def _symbol(char: str) -> bool:
    """Emoji and other symbols are ordinary in reviews and messages."""
    return unicodedata.category(char).startswith("S") and ord(char) > 127


def _deviations_in(profile: FieldProfile, value: str) -> list[str]:
    out: list[str] = []
    look = normalise_detailed(value)
    if _still_encoded(value):
        out.append("decodes-again")  # still encoded after the request was parsed: evasion, or a client bug
    if look.comments:
        out.append("comment-marker")
    if look.line_breaks and "\n" not in profile.chars and profile.kind != "json":
        out.append("line-break")
    limit = max(profile.max_len * 2, profile.max_len + 40)
    kind = profile.kind
    if kind == "empty" and value != "":
        out.append("not-empty")
    elif kind == "secret":
        if len(value) > max(limit, 128):
            out.append("too-long")
    elif kind == "number":
        if NUMBER.fullmatch(value) is None or len(value) > profile.max_len + 2:
            out.append("not-a-number")
    elif kind == "email":
        if EMAIL.fullmatch(value) is None or len(value) > limit:
            out.append("not-an-email")
    elif kind == "enum":
        if value not in (profile.values or ()):
            out.append("not-a-known-value")
    elif kind == "token":
        if TOKEN.fullmatch(value) is None or len(value) > limit:
            out.append("not-a-token")
    elif kind == "json":
        if not _is_json_object(value) or len(value) > limit:
            out.append("not-json")
    else:  # prose
        if len(value) > max(limit, PROSE_FLOOR):
            out.append("too-long")
        odd = {c for i, c in enumerate(value)
               if not (c.isalnum() or c.isspace() or c in PROSE_PUNCTUATION or c in profile.chars or _symbol(c) or _price(value, i))}
        out.extend(f"unusual-character:{c}" for c in sorted(odd)[:3])
    return out


@dataclass
class Endpoint:
    samples: int
    fields: dict[str, FieldProfile]  # key is "location:name"


@dataclass
class Profile:
    endpoints: dict[str, Endpoint] = field(default_factory=dict)  # key is "METHOD template"

    # -- learning --
    @classmethod
    def learn(cls, observed: Iterable[Observed], min_samples: int = MIN_SAMPLES) -> "Profile":
        counts: Counter[str] = Counter()
        values: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for item in observed:
            try:
                template, found = fields_of(item.path, item.query, item.body)
            except ValueError:
                continue
            if not found:
                continue  # a page or an asset: nothing in it for a profile to say
            endpoint = f"{item.method.upper()} {template}"
            counts[endpoint] += 1
            for location, name, value in found:
                bucket = values[endpoint][f"{location}:{name}"]
                if len(bucket) < MAX_VALUES_KEPT:
                    bucket.append(value)
        profile = cls()
        for endpoint, n in counts.items():
            if n < min_samples:
                continue
            fields = {key: infer(key.split(":", 1)[1], bucket) for key, bucket in values[endpoint].items()
                      if len(bucket) >= min_samples}
            if fields:
                profile.endpoints[endpoint] = Endpoint(n, fields)
        return profile

    # -- checking --
    def check(self, method: str, path: str, query: str = "", body: str = "") -> Check:
        try:
            template, found = fields_of(path, query, body)
        except ValueError:
            return Check(False, ("too-complex",))
        endpoint = self.endpoints.get(f"{method.upper()} {template}")
        if endpoint is None:
            return Check(False, ("unknown-endpoint",))
        deviations: list[str] = []
        for location, name, value in found:
            key = f"{location}:{name}"
            profile = endpoint.fields.get(key)
            if profile is None:
                deviations.append(f"unknown-field:{key}")
                continue
            deviations.extend(f"{key}:{why}" for why in _deviations_in(profile, value))
        return Check(True, tuple(deviations))

    # -- storage --
    def to_dict(self) -> dict[str, Any]:
        return {"version": VERSION, "endpoints": {
            name: {"samples": e.samples, "fields": {key: f.to_dict() for key, f in e.fields.items()}}
            for name, e in sorted(self.endpoints.items())}}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Profile":
        if data.get("version") != VERSION:
            raise ValueError(f"unsupported profile version {data.get('version')!r}")
        profile = cls()
        for name, e in data["endpoints"].items():
            fields = {}
            for key, f in e["fields"].items():
                if f["kind"] not in KINDS:
                    raise ValueError(f"unknown field kind {f['kind']!r}")
                fields[key] = FieldProfile(**f)
            profile.endpoints[name] = Endpoint(e["samples"], fields)
        return profile

    def save(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_suffix(".partial")
        partial.write_text(json.dumps(self.to_dict(), indent=1, sort_keys=True))
        partial.replace(target)  # a half-written file is never what the Gate reads

    @classmethod
    def load(cls, path: str | Path) -> "Profile":
        return cls.from_dict(json.loads(Path(path).read_text()))

    def describe(self) -> str:
        lines = [f"{'endpoint':44} {'field':24} {'kind':7} {'n':>5} {'p99':>4} {'max':>4}  notable characters"]
        for name, e in sorted(self.endpoints.items()):
            for key, f in sorted(e.fields.items()):
                notable = "".join(sorted(c for c in f.chars if c not in PROSE_PUNCTUATION))
                extra = f"  {{{', '.join(f.values)}}}" if f.values else ""
                lines.append(f"{name[:44]:44} {key[:24]:24} {f.kind:7} {f.samples:>5} {f.p99_len:>4} {f.max_len:>4}  {notable}{extra}")
        return "\n".join(lines)


def load_journeys(path: str | Path) -> Iterator[Observed]:
    """Read requests recorded by ``scripts.journeys`` (one JSON object per line)."""
    for line in Path(path).read_text().splitlines():
        if line.strip():
            row = json.loads(line)
            yield Observed(row["method"], row["path"], row.get("query", ""), row.get("body", ""))


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Build or show a per-field profile of normal traffic.")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="learn a profile from recorded journeys")
    build.add_argument("--journeys", type=Path, default=Path("data/journeys/shop.jsonl"))
    build.add_argument("--out", type=Path, default=Path("data/models/profile.json"))
    build.add_argument("--min-samples", type=int, default=MIN_SAMPLES)
    show = sub.add_parser("show", help="print a profile")
    show.add_argument("--profile", type=Path, default=Path("data/models/profile.json"))
    args = parser.parse_args()
    if args.command == "build":
        profile = Profile.learn(load_journeys(args.journeys), args.min_samples)
        profile.save(args.out)
        fields = sum(len(e.fields) for e in profile.endpoints.values())
        print(f"profiled {len(profile.endpoints)} endpoints and {fields} fields -> {args.out}")
    else:
        print(Profile.load(args.profile).describe())


if __name__ == "__main__":
    main()
