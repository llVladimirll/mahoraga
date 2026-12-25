"""Tests for the decoy module: schema, generation, traps, honeytokens, fallback and safety."""

import json
import logging
import re
import threading
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from decoy.backend import DecoyBackend, DecoyRequest, DecoyResponse
from decoy.faker_backend import FakerDecoy
from decoy.honeytoken import HoneytokenTracker
from decoy.install import InstallKeyError, load_or_create_key, read_key
from decoy.main import create_app
from decoy.schema import DefinitionError, load_definition, parse_definition
from decoy import traps
from exit_guard.guard import ExitGuard, GuardLimits

SHIPPED = Path(__file__).parent.parent / "decoy" / "definitions" / "juice-shop.yaml"
KEY = b"k" * 32
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")


def definition(**extra) -> dict:
    """A small definition in the shape of the spec: a list endpoint, a login and two traps."""
    document = {
        "app": "test",
        "fallback": "404",
        "endpoints": [
            {"path": "/rest/products", "response": {
                "type": "list", "count": [10, 30],
                "item": {"id": "int", "name": {"type": "product_name"},
                         "price": {"type": "float", "range": [10000, 500000]},
                         "description": {"type": "sentence"}}}},
            {"path": "/rest/user/login", "method": "POST", "response": {
                "type": "object", "fields": {"token": {"type": "honeytoken"}, "email": {"type": "email"}}}},
        ],
        "traps": ["/rest/admin/export", "/.env.old-{hex}"],
        "honeytokens": {"track": True},
    }
    document.update(extra)
    return document


def foreign_jwt() -> str:
    """A well-formed JWT from some other issuer, built at run time (a literal one trips secret scanners)."""
    import base64
    import hashlib
    import hmac

    def part(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    signing_input = part(b'{"alg":"HS256","typ":"JWT"}') + "." + part(b'{"sub":"someone-else","iat":1516239022}')
    return signing_input + "." + part(hmac.new(b"another-issuer", signing_input.encode(), hashlib.sha256).digest())


def make(document: dict | None = None, key: bytes = KEY) -> FakerDecoy:
    return FakerDecoy(parse_definition(document or definition()), key)


def ask(decoy: FakerDecoy, path: str, *, method: str = "GET", session: str = "s1") -> DecoyResponse:
    return decoy.handle(DecoyRequest(method, path, session))


def body(response: DecoyResponse):
    return json.loads(response.body)


# --- shape and types ---------------------------------------------------------------------

def test_list_endpoint_has_the_declared_shape_and_types():
    items = body(ask(make(), "/rest/products"))
    assert isinstance(items, list) and items
    for item in items:
        assert set(item) == {"id", "name", "price", "description"}
        assert isinstance(item["id"], int) and not isinstance(item["id"], bool)
        assert isinstance(item["name"], str) and item["name"]
        assert isinstance(item["price"], float) and 10000 <= item["price"] <= 500000
        assert isinstance(item["description"], str) and item["description"]


@pytest.mark.parametrize("count", [1, 7, 25])
def test_a_fixed_list_count_is_honoured(count):
    document = definition(endpoints=[{"path": "/x", "response": {"type": "list", "count": count, "item": "int"}}])
    assert len(body(ask(make(document), "/x"))) == count


def test_a_list_count_range_is_honoured_and_actually_varies():
    decoy = make()
    sizes = {len(body(ask(decoy, "/rest/products", session=f"s{n}"))) for n in range(60)}
    assert all(10 <= size <= 30 for size in sizes)
    assert len(sizes) > 5  # not a constant


def test_every_documented_field_type_produces_the_right_python_type():
    fields = {name: {"type": name} for name in
              ("int", "float", "string", "sentence", "word", "name", "product_name", "email", "bool", "uuid", "datetime")}
    document = definition(endpoints=[{"path": "/t", "response": {"type": "object", "fields": fields}}])
    result = body(ask(make(document), "/t"))
    assert isinstance(result["int"], int) and isinstance(result["float"], float) and isinstance(result["bool"], bool)
    for name in ("string", "sentence", "word", "name", "product_name", "email", "uuid", "datetime"):
        assert isinstance(result[name], str) and result[name]
    assert re.fullmatch(r"[0-9a-f-]{36}", result["uuid"])
    assert datetime.fromisoformat(result["datetime"].rstrip("Z"))
    assert result["email"].endswith(EXAMPLE_DOMAINS)  # never an address of a real person


def test_number_ranges_are_respected():
    document = definition(endpoints=[{"path": "/n", "response": {"type": "list", "count": 200, "item": {
        "i": {"type": "int", "range": [3, 5]}, "f": {"type": "float", "range": [1.5, 2.5]}}}}])
    rows = body(ask(make(document), "/n"))
    assert {row["i"] for row in rows} <= {3, 4, 5} and len({row["i"] for row in rows}) == 3
    assert all(1.5 <= row["f"] <= 2.5 for row in rows)


def test_locale_changes_the_language_of_names():
    document = definition(endpoints=[{"path": "/n", "response": {"type": "list", "count": 20, "item": {
        "latin": {"type": "name"}, "japanese": {"type": "name", "locale": "ja_JP"}}}}])
    rows = body(ask(make(document), "/n"))
    assert all(row["latin"].isascii() for row in rows)
    assert any(not row["japanese"].isascii() for row in rows)


def test_objects_and_lists_nest():
    document = definition(endpoints=[{"path": "/deep", "response": {"type": "object", "fields": {
        "orders": {"type": "list", "count": 2, "item": {
            "id": "int", "lines": {"type": "list", "count": 3, "item": {"sku": "string", "ok": "bool"}}}}}}}])
    orders = body(ask(make(document), "/deep"))["orders"]
    assert len(orders) == 2 and all(len(order["lines"]) == 3 and "sku" in order["lines"][0] for order in orders)


def test_constants_and_fixed_text_can_be_mixed_in():
    document = definition(endpoints=[{"path": "/c", "response": {
        "status": {"type": "const", "value": "success"}, "version": 3, "id": "int"}}])
    result = body(ask(make(document), "/c"))
    assert result["status"] == "success" and result["version"] == 3


# --- consistency -------------------------------------------------------------------------

def test_one_session_sees_the_same_fake_data_every_time():
    decoy = make()
    assert ask(decoy, "/rest/products", session="alice").body == ask(decoy, "/rest/products", session="alice").body


def test_different_sessions_see_different_data():
    decoy = make()
    assert ask(decoy, "/rest/products", session="alice").body != ask(decoy, "/rest/products", session="bob").body


def test_data_is_stable_across_restarts_but_differs_between_installs():
    assert ask(make(), "/rest/products").body == ask(make(), "/rest/products").body
    assert ask(make(), "/rest/products").body != ask(make(key=b"x" * 32), "/rest/products").body


def test_shared_tables_agree_between_the_list_and_the_detail_page():
    document = definition(
        collections={"items": {"count": 5, "fields": {"id": "sequence", "name": "product_name"}}},
        endpoints=[
            {"path": "/items", "response": {"type": "collection", "name": "items"}},
            {"path": "/items/{id}", "response": {"type": "row", "collection": "items"}},
        ])
    decoy = make(document)
    listing = body(ask(decoy, "/items"))
    assert [body(ask(decoy, f"/items/{row['id']}")) for row in listing] == listing
    assert ask(decoy, "/items/99").status == 404 and ask(decoy, "/items/1/extra").status == 404


# --- traps -------------------------------------------------------------------------------

def test_a_trap_hit_emits_the_attacker_signal_and_a_believable_answer():
    decoy = make()
    trap = decoy.trap_paths[0]
    response = ask(decoy, trap)
    assert response.signal == "trap-hit" and response.status == 200
    data = body(response)
    assert data["status"] == "success" and data["data"] and "token" in data


def test_trap_matching_ignores_case_and_a_trailing_slash():
    decoy = make()
    assert ask(decoy, decoy.trap_paths[1].upper() + "/").signal == "trap-hit"


def test_ordinary_requests_carry_no_signal():
    decoy = make()
    assert all(ask(decoy, path).signal is None for path in ("/rest/products", "/nope", "/rest/admin"))


def test_trap_names_depend_on_the_install_key():
    first, other = make().trap_paths, make(key=b"x" * 32).trap_paths
    assert first[1] != other[1] and re.fullmatch(r"/\.env\.old-[0-9a-f]{8}", first[1])
    assert first[0] == other[0] == "/rest/admin/export"  # a template without {hex} is used as written


def test_the_shipped_definition_commits_no_fixed_trap_names():
    templates = load_definition(SHIPPED).trap_templates
    assert templates and all("{hex}" in template for template in templates)


def test_a_trap_may_not_shadow_a_real_endpoint():
    with pytest.raises(DefinitionError, match="also an endpoint"):
        parse_definition(definition(traps=["/rest/products"]))


def test_a_trap_link_planted_in_a_page_is_the_real_trap_path():
    document = definition(endpoints=[{"path": "/robots.txt", "response": {"type": "text", "body": "Disallow: {trap:1}"}}])
    decoy = make(document)
    assert decoy.trap_paths[1].encode() in ask(decoy, "/robots.txt").body


# --- fallback ----------------------------------------------------------------------------

def test_undefined_paths_get_a_404_by_default():
    response = ask(make(), "/nothing/here")
    assert response.status == 404 and response.signal is None


def test_mimic_answers_believably_under_known_prefixes_only():
    decoy = make(definition(fallback="mimic"))
    assert ask(decoy, "/rest/anything/else").status == 200
    assert body(ask(decoy, "/rest/anything"))["status"] == "success"
    assert body(ask(decoy, "/rest/anything", method="POST")) == {"status": "success"}
    assert ask(decoy, "/wp-admin/setup.php").status == 404  # not a prefix this app uses


def test_a_known_path_with_the_wrong_method_uses_the_fallback():
    assert ask(make(), "/rest/products", method="DELETE").status == 404


def test_head_answers_without_a_body():
    response = ask(make(), "/rest/products", method="HEAD")
    assert response.status == 200 and response.body == b""


# --- honeytokens -------------------------------------------------------------------------

def login_token(decoy: FakerDecoy, session: str = "s1") -> str:
    return body(ask(decoy, "/rest/user/login", method="POST", session=session))["token"]


def test_a_login_hands_out_a_tracked_token_that_is_recognised_later():
    token = login_token(make())
    found = HoneytokenTracker(KEY).find(f"Authorization: Bearer {token}")
    assert [item.token for item in found] == [token]
    assert found[0].session_tag == HoneytokenTracker(KEY).tag_for("s1")


def test_a_honeytoken_is_found_wherever_it_appears_in_traffic():
    token, tracker = login_token(make()), HoneytokenTracker(KEY)
    assert tracker.find("noise", f"cookie=abc; token={token}; x=1")
    assert tracker.find(f'{{"jwt": "{token}"}}')
    assert tracker.find("/path", f"q={token}")


def test_every_session_gets_a_different_token():
    decoy = make()
    assert len({login_token(decoy, f"s{n}") for n in range(20)}) == 20


def test_other_tokens_and_tampered_tokens_are_not_honeytokens():
    token, tracker = login_token(make()), HoneytokenTracker(KEY)
    header, payload, signature = token.split(".")
    other = foreign_jwt()
    assert tracker.find(other) == []
    assert tracker.find(f"{header}.{payload}.{signature[:-3]}abc") == []  # signature changed
    assert tracker.find(f"{header}.{payload[:-2]}xx.{signature}") == []  # payload changed
    assert HoneytokenTracker(b"x" * 32).find(token) == []  # another install's key


def test_the_token_looks_like_an_hs256_jwt():
    header, payload, signature = login_token(make()).split(".")
    assert json.loads(_unb64(header)) == {"alg": "HS256", "typ": "JWT"}
    assert set(json.loads(_unb64(payload))) == {"sid", "jti", "iat"}
    assert len(signature) == 43


def _unb64(text: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def test_untracked_mode_hands_out_plain_tokens():
    document = definition(honeytokens={"track": False})
    token = login_token(make(document))
    assert token.count(".") == 2 and HoneytokenTracker(KEY).find(token) == []


# --- the interface -----------------------------------------------------------------------

def test_a_decoy_is_given_only_a_method_a_path_a_session_and_the_gates_alert_state():
    """Nothing the client sent beyond the path: no query, body, headers, cookies or address.

    ``armed`` is the Gate's own state (whether it is at its highest awareness level), not client data.
    """
    assert [name for name in DecoyRequest.__dataclass_fields__] == ["method", "path", "session_id", "armed"]


def test_another_strategy_can_replace_the_faker_decoy_behind_the_same_interface():
    class Tarpit(DecoyBackend):
        def __init__(self) -> None:
            self.seen: list[DecoyRequest] = []

        def handle(self, request: DecoyRequest) -> DecoyResponse:
            self.seen.append(request)
            return DecoyResponse(200, "text/plain", b"slow")

    tarpit = Tarpit()
    client = TestClient(create_app(tarpit))
    response = client.post("/anything?q=SECRET-QUERY", content=b"SECRET-BODY", headers={"X-Mahoraga-Session": "abc"})
    assert response.text == "slow"
    assert tarpit.seen == [DecoyRequest("POST", "/anything", "abc")]  # no query, no body, no other header


def test_nothing_the_client_sends_is_echoed_back():
    client = TestClient(create_app(make()))
    marker = "ZZ-ATTACKER-MARKER-ZZ"
    responses = [
        client.get("/rest/products", params={"q": f"<script>{marker}</script>"}),
        client.post("/rest/user/login", json={"email": marker, "password": marker}),
        client.get(f"/{marker}"), client.get(f"/rest/basket/{marker}"),
        client.get("/rest/products", headers={"X-Test": marker, "Cookie": f"a={marker}"}),
    ]
    assert all(marker not in response.text for response in responses)


def test_the_service_applies_definition_headers_and_content_types():
    document = definition(headers={"X-Powered-By": "Express"})
    client = TestClient(create_app(make(document)))
    response = client.get("/rest/products")
    assert response.headers["x-powered-by"] == "Express" and response.headers["content-type"].startswith("application/json")


# --- the shipped Juice Shop definition ---------------------------------------------------

@pytest.fixture(scope="module")
def shipped() -> FakerDecoy:
    return FakerDecoy.load(SHIPPED, KEY)


@pytest.mark.parametrize("method,path", [
    ("GET", "/"), ("GET", "/robots.txt"), ("GET", "/rest/products"), ("GET", "/rest/products/search"),
    ("GET", "/api/Products"), ("GET", "/api/Products/2"), ("GET", "/api/Users"), ("GET", "/api/Feedbacks"),
    ("POST", "/rest/user/login"), ("GET", "/rest/user/whoami"), ("GET", "/rest/basket/4"),
])
def test_shipped_endpoints_answer_and_never_trip_exit_guard(shipped, method, path):
    """Decoy answers still leave through Exit Guard, so they must not look like a leak."""
    response = ask(shipped, path, method=method)
    assert response.status == 200
    assert ExitGuard(GuardLimits()).inspect(response.media_type, response.body) is None


def test_shipped_emails_all_use_reserved_example_domains(shipped):
    text = " ".join(ask(shipped, p).body.decode() for p in ("/api/Users", "/rest/user/whoami", *shipped.trap_paths[:1]))
    emails = re.findall(r"[\w.+-]+@[\w.-]+", text)
    assert emails and all(email.endswith(EXAMPLE_DOMAINS) for email in emails)


def test_the_shipped_robots_file_leads_a_scanner_to_a_trap(shipped):
    page = ask(shipped, "/robots.txt").body.decode()
    assert any(trap in page for trap in shipped.trap_paths)
    assert ask(shipped, re.search(r"Disallow: (\S+)", page).group(1)).signal == "trap-hit"


# --- interaction log ---------------------------------------------------------------------

def logged(caplog) -> list[dict]:
    return [json.loads(record.message) for record in caplog.records if record.name == "decoy"]


def test_every_interaction_is_logged_with_path_method_verdict_and_time(caplog):
    caplog.set_level(logging.INFO, logger="decoy")
    decoy = make()
    ask(decoy, "/rest/products")
    ask(decoy, "/missing")
    ask(decoy, decoy.trap_paths[0])
    entries = logged(caplog)
    assert [entry["verdict"] for entry in entries] == ["endpoint", "fallback-404", "trap"]
    assert all(set(entry) == {"ts", "method", "path", "verdict", "signal", "session"} for entry in entries)
    assert datetime.fromisoformat(entries[0]["ts"]) and entries[2]["signal"] == "trap-hit"


def test_a_trap_hit_is_logged_as_a_warning_and_raw_session_ids_are_not_logged(caplog):
    caplog.set_level(logging.INFO, logger="decoy")
    decoy = make()
    ask(decoy, decoy.trap_paths[0], session="198.51.100.7")
    record = next(r for r in caplog.records if r.name == "decoy")
    assert record.levelno == logging.WARNING and "198.51.100.7" not in record.message


# --- definition validation ---------------------------------------------------------------

def endpoint(response, path="/x", **extra) -> dict:
    return {"endpoints": [{"path": path, "response": response, **extra}]}


@pytest.mark.parametrize("change,message", [
    ({"fallback": "explode"}, "fallback"),
    (endpoint("int", path="no-slash"), "path"),
    (endpoint("int", method="STEAL"), "method"),
    (endpoint("int", status=99), "status"),
    ({"endpoints": [{"path": "/x"}]}, "needs a 'response'"),
    (endpoint("ssn"), "unknown type"),
    (endpoint("success"), r"type: const"),
    (endpoint({"type": "int", "rang": [1, 2]}), "does not take"),
    (endpoint({"type": "int", "range": [5, 1]}), "range"),
    (endpoint({"type": "int", "range": 5}), "range"),
    (endpoint({"type": "name", "locale": "xx_XX"}), "locale"),
    (endpoint({"type": "choice"}), "needs"),
    (endpoint("sequence"), "collection"),
    (endpoint({"type": "list", "count": 9999, "item": "int"}), "count"),
    (endpoint({"type": "list", "count": 3}), "item"),
    (endpoint({"type": "list", "count": [5, 2], "item": "int"}), "count"),
    (endpoint({"type": "collection", "name": "ghosts"}), "unknown collection"),
    (endpoint({"type": "row", "collection": "ghosts"}), "unknown collection"),
    (endpoint({"type": "param", "name": "id"}), "not in the endpoint path"),
    (endpoint({"type": "trap", "index": 9}), "trap index"),
    (endpoint({"type": "html", "body": "<p>"}, path="/x") | {"endpoints": [{"path": "/x", "response": {"x": {"type": "html", "body": "a"}}}]}, "whole response"),
    (endpoint({"type": "text", "body": "{trap:9}"}), "trap"),
    ({"traps": ["/ok", "bad"]}, "start"),
    ({"traps": ["/x-{salt}"]}, "placeholders"),
    ({"traps": [f"/t{n}" for n in range(11)]}, "at most"),
    ({"collections": {"c": {"count": 0, "fields": {"id": "sequence"}}}}, "count"),
    ({"collections": {"c": {"count": 3, "fields": {}}}}, "fields"),
    ({"collections": {"c": {"count": 3, "fields": {"x": {"type": "list", "count": 1, "item": "int"}}}}}, "plain values"),
])
def test_invalid_definitions_are_rejected_with_a_clear_message(change, message):
    document = definition(traps=[])
    document.update(change)
    with pytest.raises(DefinitionError, match=message):
        parse_definition(document)


def test_a_definition_must_be_a_mapping():
    with pytest.raises(DefinitionError):
        parse_definition(["not", "a", "mapping"])


def test_yaml_with_code_execution_tags_is_refused(tmp_path):
    evil = tmp_path / "evil.yaml"
    evil.write_text("app: !!python/object/apply:os.system ['id']\n")
    with pytest.raises(DefinitionError):
        load_definition(evil)


def test_oversized_or_missing_definitions_are_refused(tmp_path):
    big = tmp_path / "big.yaml"
    big.write_text("a: " + "x" * 300_000)
    for path in (big, tmp_path / "missing.yaml"):
        with pytest.raises(DefinitionError):
            load_definition(path)


# --- install key and traps ---------------------------------------------------------------

def test_the_install_key_is_created_once_with_private_permissions(tmp_path):
    path = tmp_path / "decoy" / "install.key"
    first = load_or_create_key(path)
    assert len(first) == 32 and load_or_create_key(path) == first
    assert path.stat().st_mode & 0o777 == 0o600


def test_processes_starting_together_agree_on_one_key(tmp_path):
    path, keys = tmp_path / "install.key", []
    threads = [threading.Thread(target=lambda: keys.append(load_or_create_key(path))) for _ in range(12)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert len(keys) == 12 and len(set(keys)) == 1


@pytest.mark.parametrize("content,message", [("zz" * 32, "hexadecimal"), ("ab" * 40, "32 bytes")])
def test_a_damaged_key_file_is_reported(tmp_path, content, message):
    path = tmp_path / "install.key"
    path.write_text(content)
    with pytest.raises(InstallKeyError, match=message):
        read_key(path)


def test_a_missing_or_half_written_key_is_reported_after_waiting(tmp_path):
    with pytest.raises(InstallKeyError, match="not found"):
        read_key(tmp_path / "absent.key")
    partial = tmp_path / "partial.key"
    partial.write_text("ab")
    with pytest.raises(InstallKeyError, match="not found"):
        read_key(partial, wait_seconds=0.3)


def test_trap_templates_resolve_deterministically_per_key():
    assert traps.resolve(["/a-{hex}"], KEY) == traps.resolve(["/a-{hex}"], KEY)
    assert traps.resolve(["/a-{hex}"], KEY) != traps.resolve(["/a-{hex}"], b"x" * 32)
    assert traps.resolve(["/a-{hex}", "/b-{hex}"], KEY)[0][3:] != traps.resolve(["/a-{hex}", "/b-{hex}"], KEY)[1][3:]
