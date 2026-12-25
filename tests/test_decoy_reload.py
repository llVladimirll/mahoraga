"""Hot reload (7c): the decoy and the Gate follow the definition the dashboard saves, safely."""

import logging
import os
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from decoy.backend import DecoyRequest
from decoy.main import create_app as create_decoy_app
from decoy.reloading import ReloadingDecoy
from decoy.runtime import ACTIVE_NAME, MAX_RUNTIME_BYTES, Reloader, runtime_dir_from, runtime_file, signature
from decoy.schema import MAX_VALUES_PER_RESPONSE, DefinitionError, load_definition, parse_definition
from decoy.watch import DecoyWatch
from gate.config import Settings
from gate.main import load_watch

SHIPPED = Path(__file__).parent.parent / "decoy" / "definitions" / "juice-shop.yaml"
KEY = b"k" * 32


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float = 4.0) -> None:
        self.now += seconds


def definition(app: str, path: str = "/api/thing", trap: str = "/admin/dump-{hex}", status: int = 200) -> str:
    return yaml.safe_dump({
        "app": app, "fallback": "404", "traps": [trap],
        "endpoints": [{"path": path, "status": status, "response": {"type": "object", "fields": {"name": {"type": "const", "value": app}}}}],
    })


def publish(runtime: Path, text: str) -> None:
    """Write like the dashboard does: a new file moved over the old one, so the inode changes."""
    runtime.mkdir(exist_ok=True)
    temp = runtime / ".tmp"
    temp.write_text(text)
    os.replace(temp, runtime / ACTIVE_NAME)


@pytest.fixture
def paths(tmp_path):
    shipped = tmp_path / "shipped.yaml"
    shipped.write_text(definition("shipped"))
    return shipped, tmp_path / "runtime"


def build_counter():
    calls = []

    def build(path: Path) -> str:
        calls.append(path)
        return yaml.safe_load(path.read_text())["app"]

    return build, calls


# --- the Reloader ----------------------------------------------------------------------------


def test_the_shipped_definition_is_used_when_there_is_no_runtime_file(paths):
    shipped, runtime = paths
    build, _ = build_counter()
    reloader = Reloader(shipped, runtime, build)
    assert reloader.value == "shipped" and reloader.source == shipped


def test_a_runtime_file_present_at_startup_wins(paths):
    shipped, runtime = paths
    publish(runtime, definition("edited"))
    build, _ = build_counter()
    assert Reloader(shipped, runtime, build).value == "edited"


def test_a_broken_runtime_file_at_startup_falls_back_to_the_shipped_one(paths, caplog):
    shipped, runtime = paths
    publish(runtime, "app: [unclosed")
    build, _ = build_counter()
    with caplog.at_level(logging.WARNING, logger="decoy.runtime"):
        reloader = Reloader(shipped, runtime, build)
    assert reloader.value == "shipped" and "not usable" in caplog.text


def test_a_change_is_picked_up_only_after_the_check_interval(paths):
    shipped, runtime = paths
    clock, (build, calls) = Clock(), build_counter()
    reloader = Reloader(shipped, runtime, build, interval=3, clock=clock)
    assert reloader.current() == "shipped"
    publish(runtime, definition("edited"))
    clock.tick(1)
    assert reloader.current() == "shipped", "a request must not stat the disk every time"
    clock.tick(3)
    assert reloader.current() == "edited"


def test_an_unchanged_file_is_not_rebuilt(paths):
    shipped, runtime = paths
    publish(runtime, definition("edited"))
    clock, (build, calls) = Clock(), build_counter()
    reloader = Reloader(shipped, runtime, build, interval=3, clock=clock)
    for _ in range(10):
        clock.tick()
        reloader.current()
    assert len(calls) == 1


def test_a_broken_replacement_keeps_the_old_one_and_is_reported_once(paths, caplog):
    shipped, runtime = paths
    publish(runtime, definition("good"))
    clock, (build, calls) = Clock(), build_counter()
    reloader = Reloader(shipped, runtime, build, interval=3, clock=clock)
    publish(runtime, "app: [unclosed")
    with caplog.at_level(logging.WARNING, logger="decoy.runtime"):
        for _ in range(5):
            clock.tick()
            assert reloader.current() == "good"
    assert caplog.text.count("cannot be loaded") == 1, "a broken file is reported once, not on every request"
    publish(runtime, definition("fixed"))
    clock.tick()
    assert reloader.current() == "fixed"


def test_removing_the_runtime_file_returns_to_the_shipped_definition(paths):
    shipped, runtime = paths
    publish(runtime, definition("edited"))
    clock, (build, _) = Clock(), build_counter()
    reloader = Reloader(shipped, runtime, build, interval=3, clock=clock)
    (runtime / ACTIVE_NAME).unlink()
    clock.tick()
    assert reloader.current() == "shipped"


def test_a_rewrite_in_place_is_noticed_too(paths):
    shipped, runtime = paths
    publish(runtime, definition("first"))
    clock, (build, _) = Clock(), build_counter()
    reloader = Reloader(shipped, runtime, build, interval=3, clock=clock)
    target = runtime / ACTIVE_NAME
    target.write_text(definition("second-longer-name"))
    clock.tick()
    assert reloader.current() == "second-longer-name"


def test_symlinks_and_oversized_files_are_not_followed(tmp_path):
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text(definition("outside"))
    (runtime / ACTIVE_NAME).symlink_to(outside)
    assert runtime_file(runtime) is None
    (runtime / ACTIVE_NAME).unlink()
    (runtime / ACTIVE_NAME).write_text("x" * (MAX_RUNTIME_BYTES + 1))
    assert runtime_file(runtime) is None
    assert runtime_file(None) is None and signature(None) is None and signature(tmp_path / "nope") is None


def test_a_service_with_nothing_to_load_says_so_instead_of_starting_empty(tmp_path):
    with pytest.raises(RuntimeError):
        Reloader(None, tmp_path / "none", lambda path: path)


def test_an_empty_setting_switches_hot_reload_off():
    assert runtime_dir_from("") is None and runtime_dir_from(None) is None and runtime_dir_from("/x") == Path("/x")


# --- the decoy follows the definition ------------------------------------------------------------


def ask(decoy, path: str):
    return decoy.handle(DecoyRequest("GET", path))


def test_the_decoy_serves_an_edit_without_a_restart_and_survives_a_bad_one(paths):
    shipped, runtime = paths
    clock = Clock()
    decoy = ReloadingDecoy(shipped, runtime, KEY, interval=3, clock=clock)
    assert b"shipped" in ask(decoy, "/api/thing").body
    publish(runtime, definition("edited"))
    clock.tick()
    assert b"edited" in ask(decoy, "/api/thing").body
    publish(runtime, "endpoints: not-a-list")
    clock.tick()
    assert b"edited" in ask(decoy, "/api/thing").body, "a bad definition must not take the decoy down"
    assert decoy.source == runtime / ACTIVE_NAME


def test_a_definition_that_parses_as_yaml_but_not_as_a_decoy_is_refused_too(paths):
    shipped, runtime = paths
    clock = Clock()
    decoy = ReloadingDecoy(shipped, runtime, KEY, interval=3, clock=clock)
    publish(runtime, yaml.safe_dump({"app": "x", "endpoints": [{"path": "/a", "response": {"type": "nonsense"}}]}))
    clock.tick()
    assert ask(decoy, "/anything").status == 404 and decoy.source == shipped


def test_the_decoy_service_reads_its_runtime_directory_from_the_environment(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    publish(runtime, definition("from-env"))
    key = tmp_path / "install.key"
    key.write_text("ab" * 32 + "\n")
    monkeypatch.setenv("DECOY_DEFINITION", str(SHIPPED))
    monkeypatch.setenv("DECOY_KEY_FILE", str(key))
    monkeypatch.setenv("DECOY_RUNTIME_DIR", str(runtime))
    with TestClient(create_decoy_app()) as client:
        assert b"from-env" in client.get("/api/thing").content
    monkeypatch.setenv("DECOY_RUNTIME_DIR", "")  # empty: hot reload off, the shipped definition only
    with TestClient(create_decoy_app()) as client:
        assert b"from-env" not in client.get("/api/thing").content


# --- the Gate follows the traps ------------------------------------------------------------------


def watch(paths, **options):
    shipped, runtime = paths
    key_file = shipped.parent / "install.key"
    return DecoyWatch.load(shipped, key_file, runtime, **options)


def test_the_gate_watches_the_new_traps_after_an_edit_and_forgets_the_old(paths):
    shipped, runtime = paths
    clock = Clock()
    gate_watch = watch(paths, interval=3, clock=clock)
    from decoy import traps
    key = (shipped.parent / "install.key").read_text().strip()
    old = traps.resolve(["/admin/dump-{hex}"], bytes.fromhex(key))[0]
    assert gate_watch.is_trap(old)
    publish(runtime, definition("edited", trap="/internal/backup-{hex}"))
    clock.tick()
    new = traps.resolve(["/internal/backup-{hex}"], bytes.fromhex(key))[0]
    assert gate_watch.is_trap(new) and not gate_watch.is_trap(old)


def test_armed_traps_follow_the_edit_as_well(paths):
    shipped, runtime = paths
    clock = Clock()
    gate_watch = watch(paths, interval=3, clock=clock)
    from decoy import traps
    key = bytes.fromhex((shipped.parent / "install.key").read_text().strip())
    document = yaml.safe_load(definition("edited"))
    document["armed_traps"] = ["/secret/armed-{hex}"]
    publish(runtime, yaml.safe_dump(document))
    clock.tick()
    armed = traps.resolve(["/secret/armed-{hex}"], key)[0]
    assert gate_watch.is_trap(armed, armed=True) and not gate_watch.is_trap(armed, armed=False)


def test_a_broken_edit_does_not_change_what_the_gate_watches(paths):
    shipped, runtime = paths
    clock = Clock()
    gate_watch = watch(paths, interval=3, clock=clock)
    from decoy import traps
    key = bytes.fromhex((shipped.parent / "install.key").read_text().strip())
    old = traps.resolve(["/admin/dump-{hex}"], key)[0]
    publish(runtime, "traps: not-a-list")
    clock.tick()
    assert gate_watch.is_trap(old)


def test_without_a_runtime_directory_the_gate_watches_the_shipped_traps_only(paths):
    from decoy import traps
    shipped, _ = paths
    gate_watch = DecoyWatch.load(shipped, shipped.parent / "install.key", None)
    key = bytes.fromhex((shipped.parent / "install.key").read_text().strip())
    assert gate_watch.is_trap(traps.resolve(["/admin/dump-{hex}"], key)[0])


def test_the_gate_takes_the_runtime_directory_from_its_settings(tmp_path):
    runtime = tmp_path / "runtime"
    publish(runtime, definition("edited"))
    settings = replace(Settings.from_env(), decoy_key_file=str(tmp_path / "install.key"),
                       decoy_definition=str(SHIPPED), decoy_runtime_dir=str(runtime))
    assert load_watch(settings) is not None
    assert Settings.from_env().decoy_runtime_dir == "data/decoy-config"


# --- an endpoint cannot be made to generate an unbounded amount of data ------------------------------


def nested(count: int, depth: int) -> dict:
    node: dict = {"type": "list", "count": count, "item": "int"}
    for _ in range(depth - 1):
        node = {"type": "list", "count": count, "item": node}
    return node


def test_nested_lists_are_capped_by_what_one_response_may_contain():
    ok = parse_definition({"endpoints": [{"path": "/a", "response": nested(100, 2)}]})
    assert len(ok.endpoints) == 1
    with pytest.raises(DefinitionError, match="could contain up to"):
        parse_definition({"endpoints": [{"path": "/a", "response": nested(500, 3)}]})
    assert MAX_VALUES_PER_RESPONSE == 20_000


def test_the_shipped_definition_is_far_below_that_cap():
    from decoy.schema import worst_case_values
    definition_ = load_definition(SHIPPED)
    biggest = max(worst_case_values(e.response, definition_.collections) for e in definition_.endpoints if hasattr(e.response, "fields") or hasattr(e.response, "item"))
    assert biggest < MAX_VALUES_PER_RESPONSE / 10
