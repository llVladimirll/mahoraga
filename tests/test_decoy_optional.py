"""The decoy is optional: the Gate must behave the same with or without it."""

import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
import yaml
from fakeredis import FakeAsyncRedis
from fastapi.testclient import TestClient

from brain.brain import Brain
from gate.config import Settings
from gate.main import create_app
from tests.test_brain_gate import UNUSUAL_URL, settings  # noqa: F401  (fixture)

ROOT = Path(__file__).parent.parent


def test_decoy_is_off_by_default(monkeypatch):
    monkeypatch.delenv("DECOY_MODE", raising=False)
    assert Settings.from_env().decoy_mode == "off"


@pytest.mark.parametrize("value,expected", [("off", "off"), (" Shadow ", "shadow"), ("ON", "on")])
def test_decoy_mode_is_read_from_the_environment(monkeypatch, value, expected):
    monkeypatch.setenv("DECOY_MODE", value)
    assert Settings.from_env().decoy_mode == expected


def test_an_unknown_decoy_mode_is_rejected_at_start_up(monkeypatch):
    monkeypatch.setenv("DECOY_MODE", "maybe")
    with pytest.raises(ValueError, match="DECOY_MODE"):
        Settings.from_env()


def test_unusual_requests_still_reach_the_real_app_and_are_flagged_when_the_decoy_is_off(settings):  # noqa: F811
    reached = []

    def real_app(request: httpx.Request) -> httpx.Response:
        reached.append(request.url.path)
        return httpx.Response(200, text="real app")

    off = replace(settings, decoy_mode="off", brain_mode="enforce", decoy_url="http://no-such-host.invalid:1")
    brain = Brain.load(off.model_dir, block_threshold=1.1)  # only the anomaly detector can object
    with TestClient(create_app(off, transport=httpx.MockTransport(real_app),
                               redis=FakeAsyncRedis(), brain=brain)) as client:
        response = client.get(UNUSUAL_URL)

    assert response.status_code == 200 and response.text == "real app"
    assert len(reached) == 1  # forwarded to the real app, not swallowed
    with sqlite3.connect(off.sqlite_path) as conn:
        assert conn.execute("SELECT rule, action, verdict FROM attacks").fetchall() == [
            ("brain:anomaly", "unusual", "unusual")
        ]


def compose() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]


def test_compose_starts_the_decoy_only_when_asked_for():
    services = compose()
    assert services["decoy"]["profiles"] == ["decoy"]
    assert "decoy" not in services["gate"].get("depends_on", [])


def test_compose_keeps_the_decoy_off_every_network_but_its_own():
    services = compose()
    assert services["decoy"]["networks"] == ["decoy-net"]
    assert "decoy-net" in services["gate"]["networks"] and "default" in services["gate"]["networks"]
    assert "ports" not in services["decoy"]


def test_the_decoy_mounts_only_its_definitions_and_the_key_all_read_only():
    mounts = compose()["decoy"]["volumes"]
    assert sorted(mounts) == ["./data/decoy-config:/app/runtime:ro", "./data/decoy:/app/secrets:ro",
                              "./decoy/definitions:/app/definitions:ro"]
    assert compose()["decoy"]["environment"]["DECOY_RUNTIME_DIR"] == "/app/runtime"


def test_the_decoy_is_locked_down():
    decoy = compose()["decoy"]
    assert decoy["read_only"] is True and decoy["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in decoy["security_opt"]
    assert decoy["depends_on"] == ["gate"]  # the Gate creates the install key


def test_the_gate_image_contains_every_decoy_module_the_gate_imports():
    """The Gate image copies a short list of decoy files; a missing one only fails once the container starts."""
    import re
    from pathlib import Path

    root = Path(__file__).parent.parent
    copied = set()
    for line in (root / "gate" / "Dockerfile").read_text().splitlines():
        if line.startswith("COPY decoy/"):
            copied |= {Path(part).stem for part in line.split()[1:-1]}
    needed, queue = set(), ["gate/main.py", "gate/firewall.py", "gate/decoy_client.py", "gate/proxy.py"]
    while queue:
        for name in re.findall(r"^(?:from|import) decoy\.(\w+)", (root / queue.pop()).read_text(), re.MULTILINE):
            if name not in needed:
                needed.add(name)
                queue.append(f"decoy/{name}.py")
    assert needed <= copied, f"Gate image is missing decoy modules: {sorted(needed - copied)}"
