"""The scripted shop visitors, run against a tiny fake shop (no network)."""

import json
import sys
from collections import Counter

import httpx
import pytest

from brain.profile import Observed, Profile
from scripts import journeys


class FakeShop:
    """Accepts what the real shop accepts, and remembers who registered."""

    def __init__(self) -> None:
        self.users: set[str] = set()
        self.seen: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, body = request.url.path, (json.loads(request.content) if request.content else {})
        self.seen.append(f"{request.method} {request.url.raw_path.decode()}")
        if path == "/api/Products/7":
            return httpx.Response(404, text="no such product")
        if path == "/api/Products":
            return httpx.Response(200, json={"data": [{"id": i, "name": f"Fruit Juice {i} (500ml)"} for i in range(1, 12)]})
        if path == "/api/Users":
            if body["email"] in self.users:
                return httpx.Response(400, json={"message": "email must be unique"})
            self.users.add(body["email"])
            return httpx.Response(201, json={"data": {"id": len(self.users)}})
        if path == "/rest/user/login":
            if body["email"] in self.users:
                return httpx.Response(200, json={"authentication": {"token": "t", "bid": 3}})
            return httpx.Response(401, text="Invalid email or password.")
        if path == "/socket.io/":
            if "sid" in request.url.params:
                raise httpx.ReadTimeout("held open by the server", request=request)
            return httpx.Response(200, text='0{"sid":"abc123"}')
        if path == "/rest/captcha/":
            return httpx.Response(200, json={"captchaId": 1, "captcha": "1+1", "answer": "2"})
        if path == "/api/BasketItems":
            return httpx.Response(200, json={"data": {"id": 9}})
        if path.startswith("/rest/products/search") and "'" in request.url.params.get("q", ""):
            return httpx.Response(500, text="<html>SQLITE_ERROR</html>")  # the real shop builds this query from raw text
        return httpx.Response(200, json={})


def record(visitors: int = 25, seed: int = 4):
    shop = FakeShop()
    with httpx.Client(base_url="http://shop.test", transport=httpx.MockTransport(shop)) as client:
        return journeys.record(client, visitors, seed), shop


def test_the_same_seed_gives_the_same_visitors():
    first, _ = record(seed=4)
    again, _ = record(seed=4)
    other, _ = record(seed=5)
    assert first.rows == again.rows and first.rows != other.rows


def test_visitors_do_the_things_shoppers_do():
    recorder, _ = record(visitors=40)
    kinds = Counter(f"{row['method']} {journeys.path_template(row['path'])[0]}" for row in recorder.rows)
    for expected in ("GET /", "GET /rest/products/search", "GET /api/Products/{n}", "POST /api/Users", "POST /rest/user/login",
                     "POST /api/BasketItems", "PUT /rest/products/{n}/reviews", "POST /api/Feedbacks", "GET /socket.io/"):
        assert kinds[expected], f"no visitor did {expected}: {dict(kinds)}"


def test_only_requests_the_shop_accepted_are_kept_and_refusals_are_counted():
    recorder, shop = record(visitors=60)
    assert len(recorder.rows) < len(shop.seen)
    product_pages = [r for r in recorder.rows if journeys.path_template(r["path"])[0] == "/api/Products/{n}"]
    assert all(r["path"] != "/api/Products/7" for r in product_pages)  # the fake shop has no product 7: a 404
    assert recorder.refused["GET /api/Products/{n} 404"] and recorder.examples["GET /api/Products/{n} 404"] == "no such product"


def test_a_search_with_an_apostrophe_is_kept_even_though_the_shop_answers_it_with_an_error():
    """Juice Shop builds that query from raw text and fails; the visitor still typed ordinary words."""
    recorder, _ = record(visitors=80)
    searched = [r["query"] for r in recorder.rows if r["path"] == "/rest/products/search"]
    assert any("%27" in query for query in searched)
    assert not any("500" in key for key in recorder.refused)


def test_a_long_poll_the_server_holds_open_is_still_recorded():
    recorder, _ = record(visitors=10)
    assert any(row["query"].count("sid=") for row in recorder.rows if row["path"] == "/socket.io/")
    assert not recorder.refused.get("timeout")


def test_rows_have_what_a_profile_needs_and_never_a_credential_header():
    recorder, _ = record(visitors=15)
    for row in recorder.rows:
        assert set(row) == {"method", "path", "query", "body"}
        assert "Authorization" not in json.dumps(row) and "Bearer" not in json.dumps(row)


def test_a_profile_learns_from_a_recording_and_the_visitors_look_normal_to_it():
    recorder, _ = record(visitors=80)
    profile = Profile.learn(Observed(**row) for row in recorder.rows)
    assert "POST /rest/user/login" in profile.endpoints and "GET /rest/products/search" in profile.endpoints
    fresh, _ = record(visitors=15, seed=99)
    searches = [row for row in fresh.rows if row["path"] == "/rest/products/search"]
    assert searches and all(profile.check(row["method"], row["path"], row["query"], row["body"]).normal_shaped for row in searches)


def test_saving_writes_json_lines(tmp_path):
    recorder, _ = record(visitors=5)
    path = tmp_path / "out" / "shop.jsonl"
    recorder.save(path)
    lines = path.read_text().splitlines()
    assert len(lines) == len(recorder.rows) and json.loads(lines[0])["method"]


@pytest.mark.parametrize("target", ["http://example.com", "https://203.0.113.5:3000", "http://shop.internal"])
def test_it_refuses_to_run_against_anything_but_this_machine(monkeypatch, tmp_path, target):
    monkeypatch.setattr(sys, "argv", ["journeys", "--target", target, "--out", str(tmp_path / "x.jsonl")])
    with pytest.raises(SystemExit) as stopped:
        journeys.main()
    assert "only run against your own lab" in str(stopped.value)
    assert not (tmp_path / "x.jsonl").exists()
