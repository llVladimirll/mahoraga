"""The settings template must tell the truth: every setting the code reads is documented, and every
documented default is the real default. A template that has drifted is how a safe-looking .env turns unsafe."""

import re
from pathlib import Path

import pytest

from dashboard.config import DashboardSettings
from gate.config import Settings
from wheel.config import WheelSettings

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = (ROOT / ".env.example").read_text()
LINE = re.compile(r"^(#\s?)?([A-Z][A-Z0-9_]+)=(.*)$")
READ = re.compile(r"(?:environ\.get|\benv|_optional_float)\(\s*\"([A-Z][A-Z0-9_]+)\"")

# Read by the code but set by docker-compose.yml for the container, not by the user's .env.
SET_BY_COMPOSE = {"DECOY_KEY_FILE", "DECOY_DEFINITION"}
# In the template but read by compose or a Dockerfile, not by the Python settings.
READ_BY_COMPOSE = {"GATE_PORT", "COMPOSE_PROFILES", "DECOY_DEFINITION_FILE", "GATE_IMAGE", "WHEEL_INTERVAL_MINUTES",
                   "DASHBOARD_PORT"}


def documented() -> dict[str, tuple[bool, str]]:
    """``{name: (is_commented_out, value)}`` for every KEY=value line in the template."""
    found = {}
    for line in EXAMPLE.splitlines():
        match = LINE.match(line.strip())
        if match:
            found[match.group(2)] = (bool(match.group(1)), match.group(3).strip())
    return found


def read_by_the_code() -> set[str]:
    text = "".join((ROOT / name).read_text() for name in ("gate/config.py", "wheel/config.py", "dashboard/config.py"))
    return set(READ.findall(text))


@pytest.fixture
def clean_env(monkeypatch):
    """No setting from the template leaks in from the machine running the tests."""
    for name in set(documented()) | read_by_the_code():
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def build():
    return Settings.from_env(), WheelSettings.from_env(), DashboardSettings.from_env()


def test_every_setting_the_code_reads_is_documented():
    missing = read_by_the_code() - set(documented()) - SET_BY_COMPOSE
    assert not missing, f"read by the code but missing from .env.example: {sorted(missing)}"


def test_every_documented_setting_is_read_by_something():
    compose = (ROOT / "docker-compose.yml").read_text() + (ROOT / "wheel/Dockerfile").read_text()
    unused = set(documented()) - read_by_the_code() - READ_BY_COMPOSE
    assert not unused, f"in .env.example but read by nothing: {sorted(unused)}"
    assert all(name in compose or name == "COMPOSE_PROFILES" for name in READ_BY_COMPOSE)


def test_the_template_as_written_is_a_valid_configuration(clean_env):
    for name, (commented, value) in documented().items():
        if not commented:
            clean_env.setenv(name, value)
    build()  # must not raise


def test_the_template_has_no_real_looking_secrets():
    # A value on the same line as a secret-looking name (an empty `NAME=` is how a required secret is documented).
    assert not re.search(r"(?im)^#?\s*\w*(password|secret|token|apikey|api_key)\w*[ \t]*=[ \t]*[^\s#]", EXAMPLE)


@pytest.mark.parametrize("name", sorted(n for n, (commented, value) in documented().items() if commented and value))
def test_a_commented_out_value_is_the_real_default(clean_env, name):
    """``# NAME=value`` documents a default: switching it on must change nothing."""
    if name in READ_BY_COMPOSE or name in SET_BY_COMPOSE:
        pytest.skip("not read by the Python settings")
    baseline = build()
    clean_env.setenv(name, documented()[name][1])
    assert build() == baseline, f"{name} in .env.example is not the default the code uses"
