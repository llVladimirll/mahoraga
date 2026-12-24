"""Tests for Exit Guard detectors and the guard itself."""

import json

import pytest

from exit_guard import detectors
from exit_guard.guard import ExitGuard, GuardLimits

JSON = "application/json; charset=utf-8"
GUARD = ExitGuard(GuardLimits(max_bytes=2_000_000, bulk_rows=150, max_emails=15))

BCRYPT_HASH = "$2b$10$" + "a" * 53
MD5_HASH = "0192023a7bbd73250516f069df18b500"


def rows(count: int, **extra) -> bytes:
    return json.dumps({"data": [{"id": i, "name": f"item {i}", **extra} for i in range(count)]}).encode()


# --- normal Juice Shop-style traffic must pass ------------------------------

@pytest.mark.parametrize("count", [46, 56, 118])  # products, quantities, challenges
def test_normal_list_sizes_pass(count):
    assert GUARD.inspect(JSON, rows(count)) is None


def test_few_public_emails_pass():
    body = json.dumps([{"comment": f"nice (user{i}@juice-sh.op)"} for i in range(10)]).encode()
    assert GUARD.inspect(JSON, body) is None


def test_hex_ids_and_etags_pass():
    body = json.dumps({"etag": MD5_HASH, "sessionId": "f" * 40, "id": 5}).encode()
    assert GUARD.inspect(JSON, body) is None


def test_timestamps_are_not_card_numbers():
    body = json.dumps({"createdAt": 1766581200000, "n": 4111111111111112}).encode()
    assert GUARD.inspect(JSON, body) is None  # epoch ms, and a bad Luhn checksum


def test_html_page_passes():
    assert GUARD.inspect("text/html", b"<html><body>Welcome</body></html>") is None


def test_empty_body_passes():
    assert GUARD.inspect(JSON, b"") is None


# --- leaks must be caught ----------------------------------------------------

def test_bulk_rows_blocked():
    assert GUARD.inspect(JSON, rows(200)) == "exit-guard:bulk-rows"


def test_nested_bulk_rows_blocked():
    body = json.dumps({"status": "ok", "result": {"users": [{"id": i} for i in range(160)]}}).encode()
    assert GUARD.inspect(JSON, body) == "exit-guard:bulk-rows"


def test_many_emails_blocked():
    body = json.dumps([f"user{i}@example.com" for i in range(30)]).encode()
    assert GUARD.inspect(JSON, body) == "exit-guard:emails"


def test_repeated_same_email_counts_once():
    body = json.dumps(["a@example.com"] * 100).encode()
    assert GUARD.inspect(JSON, body) is None


def test_bcrypt_hash_blocked():
    body = json.dumps({"note": BCRYPT_HASH}).encode()
    assert GUARD.inspect(JSON, body) == "exit-guard:password-hash"


def test_hex_hash_in_password_field_blocked():
    body = json.dumps({"id": 1, "email": "a@b.co", "password": MD5_HASH}).encode()
    assert GUARD.inspect(JSON, body) == "exit-guard:password-hash"


@pytest.mark.parametrize("card", ["4111111111111111", "5555555555554444", "378282246310005"])
def test_valid_card_numbers_blocked(card):
    assert GUARD.inspect("text/plain", f"card: {card}".encode()) == "exit-guard:card-number"


def test_oversized_dynamic_response_blocked():
    assert GUARD.inspect(JSON, b" " * 2_000_001) == "exit-guard:oversize"


# --- what is skipped ----------------------------------------------------------

@pytest.mark.parametrize("content_type", ["application/javascript", "text/css", "image/png", "font/woff2"])
def test_static_and_binary_types_are_skipped(content_type):
    assert GUARD.inspect(content_type, b"4111111111111111 " + b"x" * 3_000_000) is None


def test_findings_never_contain_the_data():
    result = GUARD.inspect(JSON, json.dumps({"password": MD5_HASH}).encode())
    assert MD5_HASH not in result


# --- detector units -----------------------------------------------------------

def test_luhn():
    assert detectors.luhn_valid("4111111111111111")
    assert not detectors.luhn_valid("4111111111111112")


def test_count_rows_ignores_non_json_and_non_objects():
    assert detectors.count_rows("not json") == 0
    assert detectors.count_rows(json.dumps(list(range(500)))) == 0


def test_user_list_with_emails_and_roles_is_blocked():
    """Shape of Juice Shop's /api/Users: every user's email in one response."""
    body = json.dumps({"data": [{"id": i, "email": f"user{i}@juice-sh.op", "role": "customer"} for i in range(25)]}).encode()
    assert GUARD.inspect(JSON, body) == "exit-guard:emails"


def test_embedded_user_record_with_md5_password_is_blocked():
    """Shape of Juice Shop's /rest/memories: a user object with a password hash."""
    body = json.dumps({"data": [{"caption": "me", "User": {"email": "a@b.co", "password": MD5_HASH}}]}).encode()
    assert GUARD.inspect(JSON, body) == "exit-guard:password-hash"
