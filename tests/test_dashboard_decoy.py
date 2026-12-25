"""Decoy configuration in the dashboard (7c): checking a definition, saving versions, and the API around them."""

import json
import os
import threading
import time
from pathlib import Path

import pytest
import yaml
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from dashboard.decoy_check import MAX_DEPTH, PreviewError, check, load, locate, preview
from dashboard.decoy_store import (KEEP_VERSIONS, Conflict, DecoyConfigStore, StoreUnavailable, UnknownVersion, clean_note)
from dashboard.main import CSRF_HEADER, create_app
from decoy.reloading import ReloadingDecoy
from decoy.runtime import ACTIVE_NAME
from decoy.schema import MAX_FILE_BYTES
from tests.test_dashboard import PASSWORD, db, log_in, make_settings  # noqa: F401  (db is a fixture)

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / "decoy" / "definitions" / "juice-shop.yaml"

GOOD = """\
app: demo
fallback: "404"
traps:
  - /admin/export-{hex}
endpoints:
  - path: /api/items
    response:
      type: list
      count: 3
      item:
        id: int
        name: { type: product_name }
"""


def edit(old: str, new: str, text: str = GOOD) -> str:
    assert old in text, old
    return text.replace(old, new, 1)


def lines(text: str, needle: str) -> int:
    """The 1-based line of the first line containing ``needle``."""
    return next(i for i, line in enumerate(text.splitlines(), 1) if needle in line)


# --- checking: the happy path -------------------------------------------------------------------


def test_the_shipped_definition_checks_clean_and_every_endpoint_renders():
    report = check(SHIPPED.read_text())
    assert report.ok and not report.errors and not report.warnings
    assert report.summary["app"] == "juice-shop" and len(report.summary["endpoints"]) == len(report.samples) >= 10
    assert all(sample["status"] and sample["bytes"] for sample in report.samples)


def test_the_readmes_decoy_example_is_a_valid_definition():
    """The README tells people to copy this block, so it has to pass the same checks as their own file."""
    import re
    block = re.search(r"```yaml\n(.*?)```", (ROOT / "README.md").read_text(), re.S).group(1)
    report = check(block)
    assert report.ok, [(e.line, e.message) for e in report.errors]


def test_the_example_in_the_schemas_docstring_is_valid_yaml_too():
    import re
    from decoy import schema
    block = re.search(r"::\n\n(.*?)\n\nA field is", schema.__doc__, re.S).group(1)
    document, _, issues = load("\n".join(line[4:] for line in block.splitlines()))
    assert not issues and document["traps"] == ["/admin/export-{hex}"]


def test_the_summary_describes_the_definition():
    summary = check(GOOD).summary
    assert summary == {"app": "demo", "fallback": "404", "endpoints": [{"path": "/api/items", "methods": ["GET"], "status": 200, "static": False}],
                       "traps": 1, "armed_traps": 0, "collections": [], "honeytokens": True}


# --- checking: YAML syntax, with the line --------------------------------------------------------


def test_a_syntax_error_says_which_line_and_column():
    text = edit("count: 3", "count: [3")
    report = check(text)
    assert not report.ok and report.errors[0].kind == "syntax"
    assert report.errors[0].line is not None and report.errors[0].line >= lines(text, "count:")
    assert report.errors[0].column is not None


def test_a_tab_used_for_indentation_is_reported_where_it_is():
    text = edit("      count: 3", "\tcount: 3")
    error = check(text).errors[0]
    assert error.kind == "syntax" and error.line == lines(text, "count:")


@pytest.mark.parametrize("text, fragment", [
    ("", "empty"),
    ("# only a comment\n", "empty"),
    ("---\napp: a\n---\napp: b\n", "one YAML document"),
])
def test_empty_and_multi_document_files_are_refused(text, fragment):
    assert fragment in check(text).errors[0].message


def test_a_definition_that_is_not_a_mapping_is_refused():
    assert "mapping" in check("- just\n- a list\n").errors[0].message
    assert "mapping" in check("just a string\n").errors[0].message


def test_a_python_object_tag_is_refused_and_never_runs(tmp_path):
    marker = tmp_path / "ran"
    text = f"app: !!python/object/apply:os.system ['touch {marker}']\nendpoints: []\n"
    report = check(text)
    assert not report.ok and report.errors[0].kind == "syntax" and report.errors[0].line == 1
    assert not marker.exists()


# --- checking: the rules a hand-edited file needs ------------------------------------------------


def test_anchors_and_aliases_are_refused_where_they_appear():
    text = "app: demo\nbase: &b {a: 1}\nother: *b\nendpoints: []\n"
    report = check(text)
    assert not report.ok and all(e.kind == "safety" for e in report.errors)
    assert {e.line for e in report.errors} == {2, 3}


def test_a_yaml_bomb_is_refused_without_being_expanded():
    bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n"
    for name, parent in zip("bcdefghi", "abcdefgh"):
        bomb += f"{name}: &{name} [*{parent},*{parent},*{parent},*{parent},*{parent},*{parent},*{parent},*{parent},*{parent}]\n"
    started = time.perf_counter()
    report = check(bomb)
    assert not report.ok and time.perf_counter() - started < 1.0
    assert all(e.kind == "safety" for e in report.errors)


def test_a_duplicate_key_is_reported_at_the_second_one():
    text = edit("fallback: \"404\"", "fallback: \"404\"\nfallback: mimic")
    error = check(text).errors[0]
    assert error.kind == "safety" and "duplicate key 'fallback'" in error.message and error.line == lines(text, "fallback: mimic")


def test_duplicate_keys_nested_inside_an_endpoint_are_found_too():
    text = edit("      count: 3", "      count: 3\n      count: 4")
    assert "duplicate key 'count'" in check(text).errors[0].message


def test_absurd_nesting_and_size_are_refused():
    deep = "a: " + "[" * (MAX_DEPTH + 5) + "]" * (MAX_DEPTH + 5) + "\n"
    assert check(deep).errors[0].kind == "limit"
    assert check("app: x\n# " + "y" * (MAX_FILE_BYTES + 1) + "\n").errors[0].kind == "limit"
    many = "items: [" + ",".join("1" for _ in range(25_000)) + "]\n"
    assert check(many).errors[0].kind == "limit"


# --- checking: schema errors point at a line ------------------------------------------------------

BAD_TYPE = """\
app: demo
endpoints:
  - path: /api/items
    response:
      type: list
      count: 3
      item:
        id: int
        price: { type: flot }
"""

EXPLICIT_FIELDS = """\
app: demo
endpoints:
  - path: /api/thing
    response:
      type: object
      fields:
        ok: bool
        price: { type: flot }
"""

SCHEMA_CASES = [
    ("a bad fallback", edit('fallback: "404"', "fallback: sometimes"), "fallback: sometimes"),
    ("a type name that does not exist", BAD_TYPE, "price:"),
    ("the same inside an explicit 'fields' block", EXPLICIT_FIELDS, "price:"),
    ("a bad status", edit("  - path: /api/items", "  - path: /api/items\n    status: 999"), "status: 999"),
    ("a bad method", edit("  - path: /api/items", "  - path: /api/items\n    method: YEET"), "method: YEET"),
    ("a trap that is not a path", edit("  - /admin/export-{hex}", "  - admin"), "- admin"),
    ("an unknown trap placeholder", edit("/admin/export-{hex}", "/admin/{nope}"), "/admin/{nope}"),
    ("an endpoint with no response", "app: demo\nendpoints:\n  - path: /api/x\n    status: 200\n", "- path: /api/x"),
    ("an endpoint with no path", "app: demo\nendpoints:\n  - response: int\n", "- response: int"),
    ("a list with a bad count", edit("count: 3", "count: 9999"), "count: 9999"),
    ("a collection field of the wrong kind", "app: demo\ncollections:\n  users:\n    count: 3\n    fields:\n      id: { type: list, item: int }\nendpoints: []\n", "id:"),
    ("a collection that does not exist", "app: demo\nendpoints:\n  - path: /api/x\n    response: { type: collection, name: ghosts }\n", "- path: /api/x"),
    ("a mapping where a list belongs", "app: demo\nendpoints: {a: 1}\n", "endpoints:"),
]


@pytest.mark.parametrize("name, text, needle", SCHEMA_CASES, ids=[c[0] for c in SCHEMA_CASES])
def test_schema_errors_are_reported_on_the_line_they_are_about(name, text, needle):
    report = check(text)
    assert not report.ok, name
    error = report.errors[0]
    assert error.kind == "schema" and error.line is not None, f"{name}: no line for {error.message!r}"
    assert error.line == lines(text, needle), f"{name}: line {error.line} for {error.message!r}"


def test_a_message_that_cannot_be_placed_still_reaches_the_user():
    _, node, _ = load(GOOD)
    assert locate(node, "something the schema never says") is None
    assert locate(node, "endpoint /nowhere: needs a 'response'") is None


def test_locating_a_path_with_dots_in_it_picks_the_right_endpoint():
    text = "app: d\nendpoints:\n  - path: /main.js\n    response: { type: text, body: x }\n  - path: /main.js.map\n    status: 700\n    response: int\n"
    assert check(text).errors[0].line == lines(text, "status: 700")


def test_every_endpoint_of_a_bigger_file_is_located_by_its_own_path():
    text = ("app: d\nendpoints:\n" + "".join(f"  - path: /e{i}\n    response: int\n" for i in range(5))
            + "  - path: /broken\n    status: 1\n    response: int\n")
    assert check(text).errors[0].line == lines(text, "status: 1")


# --- checking: the dry run ------------------------------------------------------------------------


def test_a_response_exit_guard_would_block_is_a_warning_not_an_error():
    text = "app: d\nendpoints:\n  - path: /api/people\n    response: { type: list, count: [60, 60], item: { mail: email } }\n"
    report = check(text)
    assert report.ok, "it is allowed, but the author should know"
    assert [w.kind for w in report.warnings] == ["exit-guard"] and "/api/people" in report.warnings[0].message
    assert report.samples[0]["exit_guard"]


def test_a_sample_request_that_misses_every_row_is_flagged():
    text = ("app: d\ncollections:\n  items:\n    count: 3\n    fields: { id: { type: int, range: [100, 200] }, name: word }\n"
            "endpoints:\n  - path: /api/items/{id}\n    response: { type: row, collection: items, by: id }\n")
    kinds = [w.kind for w in check(text).warnings]
    assert "render" in kinds


def test_the_dry_run_never_uses_the_real_install_key():
    """Two checks of the same text render different trap paths: each uses a key made for that call alone."""
    robots = "app: d\ntraps:\n  - /t-{hex}\nendpoints:\n  - path: /robots.txt\n    response: { type: text, body: '{trap:0}' }\n"
    first = preview(robots, "GET", "/robots.txt")["body"]
    second = preview(robots, "GET", "/robots.txt")["body"]
    assert first.startswith("/t-") and first != second


# --- previewing --------------------------------------------------------------------------------------


def test_a_preview_shows_what_the_decoy_would_answer():
    answer = preview(GOOD, "GET", "/api/items")
    assert answer["status"] == 200 and len(json.loads(answer["body"])) == 3 and not answer["truncated"]
    assert preview(GOOD, "GET", "/nothing-here")["status"] == 404


def test_a_preview_never_echoes_what_the_caller_asked_for():
    assert "attacker-chosen" not in preview(GOOD, "GET", "/api/items/attacker-chosen")["body"]


def test_a_huge_preview_is_cut_off_and_says_so():
    text = "app: d\nendpoints:\n  - path: /big\n    response: { type: list, count: 500, item: { a: sentence, b: sentence, c: sentence } }\n"
    answer = preview(text, "GET", "/big")
    assert answer["truncated"] and len(answer["body"]) <= 40_000 and answer["bytes"] > 40_000


def test_previewing_a_broken_definition_raises_with_the_report():
    with pytest.raises(PreviewError) as caught:
        preview(edit("count: 3", "count: 9999"), "GET", "/api/items")
    assert caught.value.report.errors[0].line is not None


# --- the version store -----------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path):
    return DecoyConfigStore(tmp_path / "decoy-config" if (tmp_path / "decoy-config").mkdir() is None else None)


def test_a_new_store_has_nothing_saved_and_the_shipped_definition_is_live(store):
    assert store.current_version() == 0 and store.active_text() is None and store.versions() == []


def test_saving_makes_a_numbered_version_live_and_keeps_the_text(store):
    first = store.save("app: one\n", "first", base_version=0)
    second = store.save("app: two\n", "second", base_version=1)
    assert (first.version, second.version) == (1, 2) and store.current_version() == 2
    assert store.active_text() == "app: two\n" and store.read_version(1) == "app: one\n"
    assert (store.directory / ACTIVE_NAME).read_text() == "app: two\n"
    assert [v.version for v in store.versions()] == [2, 1], "newest first"
    assert second.bytes == 9 and len(second.sha256) == 64 and second.note == "second"


def test_a_save_from_an_out_of_date_editor_is_refused(store):
    store.save("app: one\n", base_version=0)
    store.save("app: two\n", base_version=1)
    with pytest.raises(Conflict) as caught:
        store.save("app: stale\n", base_version=1)
    assert caught.value.current == 2 and store.active_text() == "app: two\n"


def test_a_rollback_is_a_new_version_so_history_only_grows(store):
    store.save("app: one\n", base_version=0)
    store.save("app: two\n", base_version=1)
    back = store.rollback(1, base_version=2)
    assert back.version == 3 and back.rollback_of == 1 and store.active_text() == "app: one\n"
    assert store.read_version(2) == "app: two\n" and "rollback to version 1" in back.note


def test_an_unknown_version_is_reported(store):
    with pytest.raises(UnknownVersion):
        store.read_version(7)
    with pytest.raises(UnknownVersion):
        store.rollback(7, base_version=0)


def test_active_yaml_is_replaced_not_rewritten_so_a_reader_never_sees_half_a_file(store):
    store.save("app: one\n", base_version=0)
    before = (store.directory / ACTIVE_NAME).stat().st_ino
    store.save("app: two\n", base_version=1)
    assert (store.directory / ACTIVE_NAME).stat().st_ino != before
    assert not list(store.directory.glob(".*.tmp")), "no temporary file is left behind"


def test_notes_are_one_short_line():
    assert clean_note("a\nb\r\nc\x00d") == "a b  c d"
    assert len(clean_note("y" * 1000)) == 200 and clean_note(None) == "" and clean_note("  padded  ") == "padded"


def test_only_the_newest_versions_are_kept_and_the_active_one_always_is(store):
    for number in range(KEEP_VERSIONS + 10):
        store.save(f"app: v{number}\n", base_version=number)
    kept = [v.version for v in store.versions()]
    assert len(kept) == KEEP_VERSIONS and kept[0] == KEEP_VERSIONS + 10 and store.read_version(kept[0]) == f"app: v{kept[0] - 1}\n"
    assert not (store.directory / "versions" / "0001.yaml").exists()


def test_a_crash_between_the_history_and_active_yaml_is_repaired_on_the_next_save(store):
    store.save("app: one\n", base_version=0)
    (store.directory / ACTIVE_NAME).write_text("app: half-written")
    store.save("app: two\n", base_version=1)
    assert (store.directory / ACTIVE_NAME).read_text() == "app: two\n"
    (store.directory / ACTIVE_NAME).unlink()  # lost entirely
    store.save("app: three\n", base_version=2)
    assert (store.directory / ACTIVE_NAME).read_text() == "app: three\n"


def test_a_stale_active_file_is_repaired_by_repair_without_waiting_for_a_save(store):
    store.save("app: one\n", base_version=0)
    store.save("app: two\n", base_version=1)
    (store.directory / ACTIVE_NAME).write_text("app: one\n")  # as if the crash came before the last step
    assert store.repair() is True and (store.directory / ACTIVE_NAME).read_text() == "app: two\n"
    assert store.repair() is False, "nothing to do the second time"


def test_the_dashboard_repairs_the_live_file_when_it_starts(db, tmp_path):  # noqa: F811
    config = tmp_path / "decoy-config"
    config.mkdir()
    DecoyConfigStore(config).save("app: saved\n", base_version=0)
    (config / ACTIVE_NAME).write_text("app: torn")
    with TestClient(create_app(make_settings(db, decoy_config_dir=str(config), decoy_definition=str(SHIPPED)), redis=FakeAsyncRedis())):
        assert (config / ACTIVE_NAME).read_text() == "app: saved\n"


def test_starting_with_an_unusable_directory_does_not_stop_the_dashboard(db, tmp_path):  # noqa: F811
    settings = make_settings(db, decoy_config_dir=str(tmp_path / "missing"), decoy_definition=str(SHIPPED))
    with TestClient(create_app(settings, redis=FakeAsyncRedis())) as client:
        assert client.get("/api/health").status_code == 200


def test_a_missing_or_unwritable_directory_is_a_clear_error(tmp_path):
    with pytest.raises(StoreUnavailable, match="chown"):
        DecoyConfigStore(tmp_path / "missing").save("app: x\n", base_version=0)
    read_only = tmp_path / "ro"
    read_only.mkdir()
    read_only.chmod(0o500)
    try:
        if os.access(read_only, os.W_OK):
            pytest.skip("running as a user that ignores directory permissions")
        with pytest.raises(StoreUnavailable):
            DecoyConfigStore(read_only).save("app: x\n", base_version=0)
    finally:
        read_only.chmod(0o700)


def test_a_damaged_history_is_reported_not_papered_over(store):
    (store.directory / "history.json").write_text("{not json")
    with pytest.raises(StoreUnavailable, match="damaged"):
        store.versions()
    (store.directory / "history.json").write_text('{"versions": 3}')
    with pytest.raises(StoreUnavailable, match="damaged"):
        store.current_version()


def test_two_saves_from_the_same_version_cannot_both_win(store):
    results, barrier = [], threading.Barrier(8)

    def attempt(number: int) -> None:
        barrier.wait()
        try:
            store.save(f"app: racer{number}\n", base_version=0)
            results.append("saved")
        except Conflict:
            results.append("conflict")

    threads = [threading.Thread(target=attempt, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count("saved") == 1 and results.count("conflict") == 7 and store.current_version() == 1


RACER = """
import sys, time
from pathlib import Path
from dashboard.decoy_store import Conflict, DecoyConfigStore
store, go, name = DecoyConfigStore(Path(sys.argv[1])), Path(sys.argv[2]), sys.argv[3]
while not go.exists():
    pass
try:
    store.save("app: " + name + "\\n", base_version=0)
    print("saved")
except Conflict:
    print("conflict")
"""


def test_separate_processes_cannot_both_win_either(tmp_path):
    """The thread lock cannot see another process; only the file lock can. Eight processes start together."""
    import subprocess
    import sys
    config, go = tmp_path / "decoy-config", tmp_path / "go"
    config.mkdir()
    racers = [subprocess.Popen([sys.executable, "-c", RACER, str(config), str(go), f"p{n}"], cwd=ROOT, stdout=subprocess.PIPE, text=True)
              for n in range(8)]
    time.sleep(1.0)  # let every interpreter reach the starting line
    go.write_text("go")
    outputs = [p.communicate(timeout=60)[0].strip() for p in racers]
    assert outputs.count("saved") == 1 and outputs.count("conflict") == 7, outputs
    assert DecoyConfigStore(config).current_version() == 1


# --- the API ------------------------------------------------------------------------------------------


@pytest.fixture
def dclient(db, tmp_path):  # noqa: F811
    config = tmp_path / "decoy-config"
    config.mkdir()
    settings = make_settings(db, decoy_config_dir=str(config), decoy_definition=str(SHIPPED))
    with TestClient(create_app(settings, redis=FakeAsyncRedis())) as client:
        client.config_dir = config
        yield client


@pytest.fixture
def token(dclient):
    return log_in(dclient)


def post(client, path, token, body, headers=None):
    return client.post(path, json=body, headers={CSRF_HEADER: token, **(headers or {})})


ROUTES_GET = ["/api/decoy/definition", "/api/decoy/versions", "/api/decoy/versions/1"]
ROUTES_POST = [("/api/decoy/validate", {"text": "a: 1"}), ("/api/decoy/preview", {"text": "a: 1", "path": "/"}),
               ("/api/decoy/definition", {"text": "a: 1", "base_version": 0}), ("/api/decoy/rollback", {"version": 1, "base_version": 0})]


@pytest.mark.parametrize("path", ROUTES_GET)
def test_reading_the_decoy_config_needs_a_login(dclient, path):
    assert dclient.get(path).status_code == 401


@pytest.mark.parametrize("path, body", ROUTES_POST)
def test_changing_or_even_checking_needs_a_login_and_the_csrf_token(dclient, path, body):
    assert dclient.post(path, json=body).status_code == 401
    log_in(dclient)
    assert dclient.post(path, json=body).status_code == 403
    assert dclient.post(path, json=body, headers={CSRF_HEADER: "wrong"}).status_code == 403


def test_the_first_read_returns_the_shipped_definition_at_version_zero(dclient, token):
    answer = dclient.get("/api/decoy/definition").json()
    assert answer["source"] == "shipped" and answer["version"] == 0 and answer["text"] == SHIPPED.read_text()
    assert answer["writable"] is True and answer["versions"] == [] and answer["report"]["ok"] is True


def test_a_valid_definition_is_saved_and_becomes_the_live_file(dclient, token):
    answer = post(dclient, "/api/decoy/definition", token, {"text": GOOD, "note": "my first edit", "base_version": 0})
    assert answer.status_code == 200 and answer.json()["version"] == 1 and not answer.json()["unchanged"]
    assert (dclient.config_dir / ACTIVE_NAME).read_text() == GOOD
    after = dclient.get("/api/decoy/definition").json()
    assert after["source"] == "runtime" and after["version"] == 1 and after["text"] == GOOD
    assert after["versions"][0]["note"] == "my first edit"


def test_a_definition_with_errors_is_refused_with_lines_and_nothing_is_written(dclient, token):
    answer = post(dclient, "/api/decoy/definition", token, {"text": BAD_TYPE, "base_version": 0})
    assert answer.status_code == 422
    errors = answer.json()["detail"]["report"]["errors"]
    assert errors[0]["line"] == lines(BAD_TYPE, "price:") and errors[0]["kind"] == "schema"
    assert not (dclient.config_dir / ACTIVE_NAME).exists() and dclient.get("/api/decoy/versions").json()["active"] == 0


def test_warnings_do_not_stop_a_save_but_come_back(dclient, token):
    text = "app: d\nendpoints:\n  - path: /api/people\n    response: { type: list, count: [60, 60], item: { mail: email } }\n"
    answer = post(dclient, "/api/decoy/definition", token, {"text": text, "base_version": 0}).json()
    assert answer["version"] == 1 and answer["warnings"][0]["kind"] == "exit-guard"


def test_saving_the_text_that_is_already_live_creates_no_new_version(dclient, token):
    post(dclient, "/api/decoy/definition", token, {"text": GOOD, "base_version": 0})
    again = post(dclient, "/api/decoy/definition", token, {"text": GOOD, "base_version": 1}).json()
    assert again["unchanged"] is True and again["version"] == 1 and len(dclient.get("/api/decoy/versions").json()["versions"]) == 1
    shipped_again = post(dclient, "/api/decoy/definition", token, {"text": SHIPPED.read_text(), "base_version": 1}).json()
    assert shipped_again["version"] == 2, "the shipped text differs from the live one, so it is a real change"


def test_a_stale_editor_gets_a_conflict_that_names_the_current_version(dclient, token):
    post(dclient, "/api/decoy/definition", token, {"text": GOOD, "base_version": 0})
    answer = post(dclient, "/api/decoy/definition", token, {"text": edit("count: 3", "count: 4"), "base_version": 0})
    assert answer.status_code == 409 and answer.json()["detail"]["current"] == 1


def test_validate_reports_without_saving(dclient, token):
    ok = post(dclient, "/api/decoy/validate", token, {"text": GOOD}).json()
    bad = post(dclient, "/api/decoy/validate", token, {"text": "app: [oops"}).json()
    assert ok["ok"] and ok["summary"]["app"] == "demo" and not bad["ok"] and bad["errors"][0]["line"] == 1
    assert not (dclient.config_dir / ACTIVE_NAME).exists()


def test_preview_through_the_api(dclient, token):
    answer = post(dclient, "/api/decoy/preview", token, {"text": GOOD, "method": "get", "path": "/api/items"})
    assert answer.status_code == 200 and len(json.loads(answer.json()["body"])) == 3
    assert post(dclient, "/api/decoy/preview", token, {"text": GOOD, "method": "FETCH", "path": "/x"}).status_code == 422
    assert post(dclient, "/api/decoy/preview", token, {"text": GOOD, "path": "no-slash"}).status_code == 422
    assert post(dclient, "/api/decoy/preview", token, {"text": "app: [", "path": "/"}).status_code == 422


def test_versions_can_be_listed_read_and_rolled_back(dclient, token):
    post(dclient, "/api/decoy/definition", token, {"text": GOOD, "note": "one", "base_version": 0})
    post(dclient, "/api/decoy/definition", token, {"text": edit("count: 3", "count: 4"), "note": "two", "base_version": 1})
    listing = dclient.get("/api/decoy/versions").json()
    assert listing["active"] == 2 and [v["note"] for v in listing["versions"]] == ["two", "one"]
    assert dclient.get("/api/decoy/versions/1").json()["text"] == GOOD
    assert dclient.get("/api/decoy/versions/9").status_code == 404
    back = post(dclient, "/api/decoy/rollback", token, {"version": 1, "base_version": 2}).json()
    assert back["version"] == 3 and (dclient.config_dir / ACTIVE_NAME).read_text() == GOOD
    assert post(dclient, "/api/decoy/rollback", token, {"version": 99, "base_version": 3}).status_code == 404
    assert post(dclient, "/api/decoy/rollback", token, {"version": 1, "base_version": 1}).status_code == 409


def test_a_rollback_to_a_version_that_no_longer_passes_the_checks_is_refused(dclient, token):
    post(dclient, "/api/decoy/definition", token, {"text": GOOD, "base_version": 0})
    path = dclient.config_dir / "versions" / "0001.yaml"
    path.write_text("app: [broken")  # as if an upgrade tightened the rules, or the file was damaged
    answer = post(dclient, "/api/decoy/rollback", token, {"version": 1, "base_version": 1})
    assert answer.status_code == 422 and dclient.get("/api/decoy/versions").json()["active"] == 1


def test_oversized_bodies_are_refused_before_they_are_read(dclient, token):
    big = "x" * (MAX_FILE_BYTES + 10)
    assert post(dclient, "/api/decoy/validate", token, {"text": big}).status_code in (413, 422)
    assert post(dclient, "/api/decoy/validate", token, {"text": "a: 1"}, headers={"content-length": "99999999"}).status_code == 413


def test_the_api_says_so_when_the_config_directory_is_not_usable(db, tmp_path):  # noqa: F811
    settings = make_settings(db, decoy_config_dir=str(tmp_path / "missing"), decoy_definition=str(SHIPPED))
    with TestClient(create_app(settings, redis=FakeAsyncRedis())) as client:
        token = log_in(client)
        info = client.get("/api/decoy/definition").json()
        assert info["writable"] is False and info["source"] == "shipped"
        answer = post(client, "/api/decoy/definition", token, {"text": GOOD, "base_version": 0})
        assert answer.status_code == 503 and "chown" in answer.json()["detail"]


def test_a_missing_shipped_definition_is_a_503_not_a_crash(db, tmp_path):  # noqa: F811
    settings = make_settings(db, decoy_config_dir=str(tmp_path), decoy_definition=str(tmp_path / "gone.yaml"))
    with TestClient(create_app(settings, redis=FakeAsyncRedis())) as client:
        log_in(client)
        assert client.get("/api/decoy/definition").status_code == 503


# --- what the form needs: choices, and YAML <-> data ------------------------------------------------------


def test_the_form_gets_its_choices_from_the_validator(dclient, token):
    from decoy.fakedata import KINDS
    answer = dclient.get("/api/decoy/schema").json()
    assert set(answer["kinds"]) == KINDS - {"sequence"} and "email" in answer["kinds"] and "sequence" not in answer["kinds"]
    assert answer["fallbacks"] == ["mimic", "404"] and "GET" in answer["methods"] and answer["static_types"] == ["html", "text"]
    assert answer["max_bytes"] == MAX_FILE_BYTES
    log_out = TestClient(dclient.app)
    assert log_out.get("/api/decoy/schema").status_code == 401


def test_the_shipped_definition_opens_as_a_form_without_problems(dclient, token):
    answer = post(dclient, "/api/decoy/to-form", token, {"text": SHIPPED.read_text()}).json()
    assert answer["problems"] == [] and len(answer["document"]["endpoints"]) >= 10
    assert {"collections", "armed_traps"} <= set(answer["document"]), "what the form does not edit is still there"


def test_a_definition_with_schema_errors_still_opens_so_the_form_can_fix_it(dclient, token):
    answer = post(dclient, "/api/decoy/to-form", token, {"text": BAD_TYPE}).json()
    assert answer["document"]["app"] == "demo" and answer["problems"][0]["line"] == lines(BAD_TYPE, "price:")


@pytest.mark.parametrize("text", ["app: [unclosed", "- a\n- list\n", "", "a: &x 1\nb: *x\n", "a: 1\na: 2\n"])
def test_text_that_cannot_be_a_form_is_refused_with_the_reason(dclient, token, text):
    answer = post(dclient, "/api/decoy/to-form", token, {"text": text})
    assert answer.status_code == 422 and answer.json()["detail"]["report"]["errors"]


def test_a_form_becomes_yaml_that_passes_the_checks(dclient, token):
    document = {"app": "demo", "fallback": "404", "traps": ["/admin/export-{hex}"],
                "endpoints": [{"path": "/api/items", "response": {"type": "list", "count": [2, 4], "item": {"id": "int", "n": "name"}}}]}
    text = post(dclient, "/api/decoy/to-yaml", token, {"document": document}).json()["text"]
    assert check(text).ok and yaml.safe_load(text) == document and text.endswith("\n")
    assert text.index("app:") < text.index("fallback:") < text.index("endpoints:"), "the order the form chose is kept"


def test_the_whole_shipped_definition_survives_form_and_back(dclient, token):
    document = post(dclient, "/api/decoy/to-form", token, {"text": SHIPPED.read_text()}).json()["document"]
    text = post(dclient, "/api/decoy/to-yaml", token, {"document": document}).json()["text"]
    assert yaml.safe_load(text) == yaml.safe_load(SHIPPED.read_text()) and check(text).ok


def test_strings_that_yaml_would_misread_stay_strings(dclient, token):
    tricky = {"app": "yes", "fallback": "404", "headers": {"X-A": "null", "X-B": "123", "X-C": "on", "X-D": "a: b", "X-E": "#hash", "X-F": "é — ✓"},
              "endpoints": []}
    text = post(dclient, "/api/decoy/to-yaml", token, {"document": tricky}).json()["text"]
    assert yaml.safe_load(text) == tricky


@pytest.mark.parametrize("document", [[1, 2], "text", 3, None])
def test_only_a_mapping_can_become_a_definition(dclient, token, document):
    assert post(dclient, "/api/decoy/to-yaml", token, {"document": document}).status_code == 422


def test_absurdly_nested_data_is_refused_not_a_crash(dclient, token):
    deep = current = {}
    for _ in range(3000):
        current["x"] = {}
        current = current["x"]
    answer = dclient.post("/api/decoy/to-yaml", content=json.dumps({"document": deep}), headers={CSRF_HEADER: token, "content-type": "application/json"})
    assert answer.status_code in (413, 422)
    assert dclient.get("/api/health").status_code == 200


def test_the_converters_need_the_csrf_token_and_a_login(dclient):
    for path, body in (("/api/decoy/to-form", {"text": "a: 1"}), ("/api/decoy/to-yaml", {"document": {"a": 1}})):
        assert dclient.post(path, json=body).status_code == 401
    log_in(dclient)
    assert dclient.post("/api/decoy/to-yaml", json={"document": {"a": 1}}).status_code == 403


# --- the whole chain: save in the dashboard, served by the decoy ---------------------------------------


def test_what_the_dashboard_saves_is_what_the_decoy_serves_without_a_restart(dclient, token):
    class Clock:
        now = 100.0

        def __call__(self):
            return self.now

    clock = Clock()
    decoy = ReloadingDecoy(SHIPPED, dclient.config_dir, b"k" * 32, interval=3, clock=clock)
    from decoy.backend import DecoyRequest
    assert decoy.handle(DecoyRequest("GET", "/api/items")).status != 200 or b"product" not in decoy.handle(DecoyRequest("GET", "/api/items")).body
    assert post(dclient, "/api/decoy/definition", token, {"text": GOOD, "base_version": 0}).status_code == 200
    clock.now += 4
    answer = decoy.handle(DecoyRequest("GET", "/api/items"))
    assert answer.status == 200 and len(json.loads(answer.body)) == 3
    post(dclient, "/api/decoy/rollback", token, {"version": 1, "base_version": 1})  # same text: still fine
    assert decoy.source == dclient.config_dir / ACTIVE_NAME


# --- how the pieces are packaged -----------------------------------------------------------------------


def compose():
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]


def test_the_dashboard_may_write_the_decoy_config_directory_and_nothing_else():
    volumes = compose()["dashboard"]["volumes"]
    assert "./data:/app/data:ro" in volumes
    writable = [v for v in volumes if not v.endswith(":ro")]
    assert writable == ["./data/decoy-config:/app/data/decoy-config"]


def test_the_install_key_stays_hidden_from_the_dashboard():
    dashboard = compose()["dashboard"]
    assert any(t.startswith("/app/data/decoy:") for t in dashboard["tmpfs"])
    for source in (ROOT / "dashboard").glob("*.py"):
        assert "install.key" not in source.read_text() and "read_key" not in source.read_text(), source.name


def test_the_decoy_and_the_gate_only_read_the_config_directory():
    services = compose()
    assert "./data/decoy-config:/app/runtime:ro" in services["decoy"]["volumes"]
    assert services["gate"]["environment"]["DECOY_RUNTIME_DIR"] == "/app/data/decoy-config"


def test_the_dashboard_image_has_the_validator_it_needs_and_pinned_dependencies():
    dockerfile = (ROOT / "dashboard" / "Dockerfile").read_text()
    assert "COPY decoy/ decoy/" in dockerfile and "COPY exit_guard/ exit_guard/" in dockerfile
    requirements = (ROOT / "dashboard" / "requirements.txt").read_text()
    assert "Faker==" in requirements and "PyYAML==" in requirements
    assert all("==" in line for line in requirements.splitlines() if line.strip() and not line.startswith("#"))
