"""Scripted shop visitors: ordinary people using a web shop, recorded as the requests they send.

Mahoraga's models were trained on generated text, and a model like that only knows the oddities its author
imagined. This script produces the other half: what the app's own users send, in the shape the app really
accepts. The recording feeds ``brain.profile``, which learns what each parameter of each endpoint normally holds.

Be clear about what it is. The visitors are synthetic: a browsing visitor, a shopper who registers, logs in,
fills a basket, writes a review and leaves feedback, and a few who mistype a password or track an order. They
reflect my idea of a shopper, so a profile built from them describes OWASP Juice Shop as I scripted it, not the
internet. Only requests the app accepted are kept, so the recording cannot contain a field the app rejects.

Run (against your own lab only; any other target is refused):

    python -m scripts.journeys --target http://127.0.0.1:3999 --visitors 200 --out data/journeys/shop.jsonl

Do not point it at the Gate while the Gate is in enforce mode with the decoy on: a request the Gate flags
would be answered with fake data and recorded as if the app had accepted it. Run it against the app directly
(a throwaway container of the shop on a local port is enough).
"""

import argparse
import json
import random
import re
import string
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx
from faker import Faker

from brain.profile import path_template

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
LOCALES = ("en_US", "en_GB", "de_DE", "fr_FR", "es_ES", "pt_BR")
DOMAINS = ("example.com", "example.org", "example.net")

# What people search a juice shop for. The live catalogue is added to this when the shop answers.
SEARCH_WORDS = (
    "apple", "banana", "orange", "lemon", "juice", "smoothie", "green", "berry", "mango", "kiwi", "carrot", "melon",
    "pomegranate", "lychee", "fruit", "pressed", "organic", "gift card", "raspberry", "strawberry", "cherry", "tea",
    "hoodie", "sticker", "t-shirt", "mug", "pen", "bag", "ginger", "coconut water", "vitamin c", "detox",
)
SIZES = ("1000ml", "500 ml", "2 litre", "1l", "six pack", "family size", "small", "large")
SMILEYS = (":)", ":-)", ":D", "<3", ";)", "xD", "^_^")
EMOJI = ("\U0001F34E", "\U0001F34B", "\U0001F44D", "\u2764\ufe0f", "\U0001F60A", "\u2b50")

ASSETS = ("/main.js", "/runtime.js", "/polyfills.js", "/vendor.js", "/styles.css", "/assets/public/favicon_js.ico",
          "/assets/i18n/en.json")
PAGES_API = ("/rest/languages", "/rest/admin/application-version", "/rest/admin/application-configuration",
             "/rest/user/whoami", "/api/Quantitys", "/api/Products", "/rest/products/search?q=")


@dataclass
class Recorder:
    """Keeps the requests the app accepted, and counts the ones it did not."""

    rows: list[dict]
    refused: Counter
    examples: dict[str, str]

    @classmethod
    def new(cls) -> "Recorder":
        return cls([], Counter(), {})

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in self.rows))


class Visitor:
    """One person using the shop. Everything they do goes through ``send``, which records accepted requests."""

    def __init__(self, client: httpx.Client, rng: random.Random, recorder: Recorder,
                 names: list[str], product_ids: list[int]) -> None:
        self.client, self.rng, self.recorder = client, rng, recorder
        self.words = list(SEARCH_WORDS) + names
        self.fakes = {locale: Faker(locale) for locale in LOCALES}
        for index, fake in enumerate(self.fakes.values()):
            fake.seed_instance(rng.randrange(2**31) + index)
        self.token: str | None = None
        self.basket: int | None = None
        self.user_id: int | None = None
        self.email = ""
        self.password = ""
        self.product_ids = product_ids or list(range(1, 30))

    # -- sending ------------------------------------------------------------------------------
    def send(self, method: str, path: str, *, json_body=None, auth: bool = False, accept=(401,),
             long_poll: bool = False) -> httpx.Response | None:
        """Send one request; keep it if the app accepted it. A long poll is held open by the server on
        purpose, so waiting for it is not a failure: the request was accepted, and that is all we record."""
        headers = {"Authorization": f"Bearer {self.token}"} if auth and self.token else {}
        request = self.client.build_request(method, path, json=json_body, headers=headers,
                                            **({"extensions": {"timeout": {"read": 0.4, "connect": 5, "write": 5, "pool": 5}}} if long_poll else {}))
        response = None
        try:
            response = self.client.send(request)
        except httpx.ReadTimeout:
            if not long_poll:
                self.recorder.refused["timeout"] += 1
                return None
        except httpx.HTTPError:
            self.recorder.refused["connection"] += 1
            return None
        if response is None or response.status_code < 400 or response.status_code in accept:
            raw_path, _, raw_query = request.url.raw_path.decode().partition("?")
            self.recorder.rows.append({"method": method, "path": raw_path, "query": raw_query,
                                       "body": request.content.decode("utf-8", "replace") if request.content else ""})
        else:
            key = f"{method} {path_template(raw_path_of(request))[0]} {response.status_code}"
            self.recorder.refused[key] += 1
            self.recorder.examples.setdefault(key, response.text[:160])
        return response

    # -- things people type -------------------------------------------------------------------
    def fake(self) -> Faker:
        return self.fakes[self.rng.choice(LOCALES)]

    def search_term(self) -> str:
        rng, words = self.rng, self.words
        pick = rng.choices(("word", "two", "variant", "sentence", "sized", "punct", "foreign", "empty"),
                           weights=(34, 20, 15, 9, 8, 8, 4, 2))[0]
        if pick == "word":
            return rng.choice(words)
        if pick == "two":
            return f"{rng.choice(words)} {rng.choice(words)}"
        if pick == "variant":
            word = rng.choice(words)
            return rng.choice((word.capitalize(), word.upper(), word[:max(3, len(word) - 2)], word + "s",
                               word.replace("a", "e", 1), f" {word} "))
        if pick == "sentence":
            return " ".join(self.fake().words(rng.randint(2, 5)))
        if pick == "sized":
            return f"{rng.choice(words)} {rng.choice(SIZES)}"
        if pick == "punct":
            return rng.choice((f"kids' {rng.choice(words)}", f"{rng.choice(words)} & {rng.choice(words)}",
                               f"cold-pressed {rng.choice(words)}", f"{rng.choice(words)}, {rng.choice(words)}",
                               f"{rng.choice(words)}?", f"{rng.choice(words)} (large)", f"100% {rng.choice(words)}"))
        if pick == "foreign":
            return self.fakes[rng.choice(("de_DE", "fr_FR", "es_ES", "pt_BR"))].word()
        return ""

    def message(self, longest: int = 3) -> str:
        rng, fake = self.rng, self.fake()
        text = " ".join(fake.sentences(rng.randint(1, longest)))
        for decoration in rng.sample((
                lambda t: t + rng.choice(("!", "!!", "...", " :)", " <3", "!!!")),
                lambda t: t + " " + rng.choice(SMILEYS),
                lambda t: t + " " + rng.choice(EMOJI),
                lambda t: f"{t} ({fake.word()})",
                lambda t: f'{t} "{fake.word()}"',
                lambda t: f"{t} {rng.randint(1, 10)}/10",
                lambda t: t.lower(), lambda t: t[:rng.randint(8, max(9, len(t)))]), k=rng.randint(0, 2)):
            text = decoration(text)
        return text or "ok"

    def make_password(self) -> str:
        rng = self.rng
        style = rng.choice(("random", "phrase", "word"))
        fake = self.fake()
        if style == "random":
            return fake.password(length=rng.randint(8, 16), special_chars=True)
        if style == "phrase":
            return "-".join(fake.words(rng.randint(2, 3))) + str(rng.randint(1, 99)) + rng.choice("!?.")
        return fake.word().capitalize() + str(rng.randint(100, 9999))

    def make_email(self) -> str:
        fake = self.fake()
        plain = lambda name: re.sub(r"[^a-z]", "", unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower())  # noqa: E731
        local = (plain(fake.first_name()) or "visitor") + self.rng.choice((".", "_", "")) + plain(fake.last_name())
        tag = self.rng.choice(("", "", "", f"+{plain(fake.word())[:6]}"))
        return f"{local}{self.rng.randint(10, 99999)}{tag}@{self.rng.choice(DOMAINS)}"

    # -- journeys -----------------------------------------------------------------------------
    def browse(self) -> None:
        self.send("GET", "/")
        for path in self.rng.sample(ASSETS, k=self.rng.randint(2, 5)):
            self.send("GET", path)
        for path in self.rng.sample(PAGES_API, k=self.rng.randint(2, 4)):
            self.send("GET", path)
        self.handshake()

    def handshake(self) -> None:
        stamp = "".join(self.rng.choices(string.ascii_letters + string.digits, k=8))
        response = self.send("GET", f"/socket.io/?EIO=4&transport=polling&t={stamp}")
        match = re.search(r'"sid":"([\w-]+)"', response.text) if response is not None else None
        if match:
            self.send("GET", f"/socket.io/?EIO=4&transport=polling&t={stamp[:7]}x&sid={match.group(1)}", long_poll=True)

    def look_around(self) -> None:
        for _ in range(self.rng.randint(1, 5)):
            # The shop answers a search with an apostrophe in it with a 500 (it builds the query from raw text). That is
            # the app's flaw, not a malformed request: the visitor typed ordinary words, so the request is kept.
            self.send("GET", "/rest/products/search?q=" + quote(self.search_term(), safe=""), accept=(500,))
        for product in self.rng.sample(self.product_ids, k=self.rng.randint(1, 3)):
            self.send("GET", f"/api/Products/{product}")
            if self.rng.random() < 0.6:
                self.send("GET", f"/rest/products/{product}/reviews")

    def register_and_login(self) -> bool:
        self.send("GET", "/api/SecurityQuestions")
        self.email, self.password = self.make_email(), self.make_password()
        answer = self.fake().word()
        created = self.send("POST", "/api/Users", json_body={
            "email": self.email, "password": self.password, "passwordRepeat": self.password,
            "securityQuestion": {"id": self.rng.randint(1, 14)}, "securityAnswer": answer})
        if created is None or created.status_code >= 400:
            return False
        self.user_id = created.json().get("data", {}).get("id")
        return self.login()

    def login(self, password: str | None = None) -> bool:
        response = self.send("POST", "/rest/user/login", json_body={"email": self.email, "password": password or self.password})
        if response is None or response.status_code != 200:
            return False
        authentication = response.json().get("authentication", {})
        self.token, self.basket = authentication.get("token"), authentication.get("bid")
        self.send("GET", "/rest/user/whoami", auth=True)
        return self.token is not None

    def shop(self) -> None:
        if self.basket is None:
            return
        self.send("GET", f"/rest/basket/{self.basket}", auth=True)
        for product in self.rng.sample(self.product_ids, k=self.rng.randint(1, 3)):
            added = self.send("POST", "/api/BasketItems", auth=True, accept=(400,), json_body={
                "ProductId": product, "BasketId": str(self.basket), "quantity": 1})  # some products allow only one
            if added is not None and added.status_code < 400 and self.rng.random() < 0.4:
                item = added.json().get("data", {}).get("id")
                self.send("PUT", f"/api/BasketItems/{item}", auth=True, json_body={"quantity": 1})
        self.send("GET", f"/rest/basket/{self.basket}", auth=True)

    def review(self) -> None:
        product = self.rng.choice(self.product_ids)
        self.send("PUT", f"/rest/products/{product}/reviews", auth=True, json_body={"message": self.message(), "author": self.email})

    def feedback(self) -> None:
        captcha = self.send("GET", "/rest/captcha/")
        if captcha is None or captcha.status_code != 200:
            return
        challenge = captcha.json()
        self.send("POST", "/api/Feedbacks", auth=True, json_body={
            "UserId": self.user_id, "captchaId": challenge["captchaId"], "captcha": challenge["answer"],
            "comment": self.message(4), "rating": self.rng.randint(1, 5)})

    def change_password(self) -> None:
        new = self.make_password()
        query = "&".join(f"{key}={quote(value, safe='')}" for key, value in (("current", self.password), ("new", new), ("repeat", new)))
        if (response := self.send("GET", f"/rest/user/change-password?{query}", auth=True)) and response.status_code == 200:
            self.password = new

    def track_order(self) -> None:
        number = f"{self.rng.randint(1000, 9999)}-{self.rng.randbytes(8).hex()}"
        self.send("GET", f"/rest/track-order/{number}")

    def mistype_password(self) -> None:
        self.email = self.email or self.make_email()
        self.send("POST", "/rest/user/login", json_body={"email": self.email, "password": self.make_password()}, accept=(401,))

    def run(self) -> None:
        rng = self.rng
        self.browse()
        if rng.random() < 0.9:
            self.look_around()
        if rng.random() < 0.7 and self.register_and_login():
            if rng.random() < 0.6:
                self.shop()
            if rng.random() < 0.35:
                self.review()
            if rng.random() < 0.3:
                self.feedback()
            if rng.random() < 0.1:
                self.change_password()
            if rng.random() < 0.1:
                self.track_order()
        elif rng.random() < 0.15:
            self.mistype_password()


def raw_path_of(request: httpx.Request) -> str:
    return request.url.raw_path.decode().partition("?")[0]


def catalogue(client: httpx.Client) -> tuple[list[str], list[int]]:
    """Product names and ids from the live shop, so visitors ask for things it really sells."""
    try:
        products = client.get("/api/Products").json().get("data", [])
    except (httpx.HTTPError, ValueError):
        return [], []
    names = [re.sub(r"\s*\(.*?\)", "", p.get("name", "")).strip().lower() for p in products]
    return sorted({n for n in names if n}), sorted(p["id"] for p in products if isinstance(p.get("id"), int))


def record(client: httpx.Client, visitors: int, seed: int, on_visitor: Callable[[int], None] | None = None) -> Recorder:
    """Let ``visitors`` people use the shop behind ``client`` and return what the shop accepted."""
    recorder = Recorder.new()
    names, product_ids = catalogue(client)
    for number in range(visitors):
        Visitor(client, random.Random(f"{seed}:{number}"), recorder, names, product_ids).run()
        if on_visitor:
            on_visitor(number + 1)
    return recorder


def main() -> None:
    parser = argparse.ArgumentParser(description="Record scripted shop visitors (your own lab only).")
    parser.add_argument("--target", required=True, help="the shop, for example http://127.0.0.1:3999")
    parser.add_argument("--visitors", type=int, default=200)
    parser.add_argument("--seed", type=int, default=None,
                        help="makes a run repeatable; leave out for a new set of visitors each time (emails must be unique in the shop)")
    parser.add_argument("--out", type=Path, default=Path("data/journeys/shop.jsonl"))
    args = parser.parse_args()
    if args.seed is None:
        args.seed = random.SystemRandom().randrange(10**9)
    host = urlsplit(args.target).hostname or ""
    if host not in LOCAL_HOSTS:
        raise SystemExit(f"refusing {host!r}: journeys are only run against your own lab on this machine")
    with httpx.Client(base_url=args.target, timeout=10) as client:
        recorder = record(client, args.visitors, args.seed, lambda n: print(f"\r{n}/{args.visitors} visitors", end="", file=sys.stderr))
    print(file=sys.stderr)
    recorder.save(args.out)
    print(f"recorded {len(recorder.rows)} accepted requests from {args.visitors} visitors -> {args.out}")
    if recorder.refused:
        print(f"the shop refused {sum(recorder.refused.values())} requests (generator or state problems; look at these):")
        for what, count in recorder.refused.most_common(12):
            print(f"  {count:4}  {what}   {recorder.examples.get(what, '')[:90]}")


if __name__ == "__main__":
    main()
