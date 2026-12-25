"""The dashboard's web UI (7b): how it is served, and the rules its source has to keep.

The UI shows text an attacker chose (paths, queries, rule names), so most of these tests are about that
text never being able to become markup, and about the page needing nothing the CSP forbids.
"""

import json
import re
import subprocess
from pathlib import Path

import pytest
from fakeredis import FakeAsyncRedis
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from dashboard import main as dashboard_main
from dashboard.main import create_app
from tests.test_dashboard import HOSTS, PASSWORD, db, make_settings  # noqa: F401  (db is a fixture)

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "dashboard" / "frontend"
SOURCES = sorted((FRONTEND / "src").rglob("*.js"))
PAGE = ('<!doctype html><html><head><title>t</title><script type="module" src="/assets/app.js"></script></head>'
        "<body><div id=app></div></body></html>")


@pytest.fixture
def built_ui(tmp_path, monkeypatch):
    """A tiny stand-in for the built UI, with a file next to it that must never be served."""
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text(PAGE)
    (static / "assets" / "app.js").write_text("console.log('ui')")
    (tmp_path / "secret.txt").write_text("not for the web")
    monkeypatch.setattr(dashboard_main, "STATIC_DIR", static)
    return static


@pytest.fixture
def ui_client(db, built_ui):  # noqa: F811
    with TestClient(create_app(make_settings(db), redis=FakeAsyncRedis())) as client:
        yield client


# --- how the UI is served -----------------------------------------------------------------


def test_the_built_ui_is_served_at_the_root_with_the_security_headers(ui_client):
    response = ui_client.get("/")
    assert response.status_code == 200 and "<div id=app>" in response.text
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_assets_are_served_with_the_headers_too(ui_client):
    response = ui_client.get("/assets/app.js")
    assert response.status_code == 200
    assert "content-security-policy" in response.headers


def test_the_ui_cannot_be_used_to_read_files_outside_its_folder(ui_client):
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt", "/assets/../../secret.txt",
                 "/%2e%2e%2fsecret.txt", "/assets/%2e%2e/%2e%2e/secret.txt"):
        response = ui_client.get(path)
        assert "not for the web" not in response.text, path


def test_the_api_still_wins_over_the_ui_and_still_needs_a_login(ui_client):
    assert ui_client.get("/api/stats").status_code == 401
    assert ui_client.get("/api/attacks").status_code == 401
    assert ui_client.get("/api/health").json()["status"] == "ok"
    assert ui_client.get("/api/nonexistent").status_code == 404  # not the UI's index page


def test_an_unknown_ui_path_is_a_404_and_not_a_login_bypass(ui_client):
    assert ui_client.get("/nope.js").status_code == 404


def test_without_a_built_ui_the_service_says_how_to_build_it(db, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(dashboard_main, "STATIC_DIR", tmp_path / "missing")
    with TestClient(create_app(make_settings(db), redis=FakeAsyncRedis())) as client:
        assert client.get("/").status_code == 200
        assert client.get("/api/health").status_code == 200


# --- the UI only calls endpoints that exist ---------------------------------------------------


def api_paths_used_by_the_ui() -> set[str]:
    found = set()
    for source in ("api.js", "live.js"):
        text = (FRONTEND / "src" / source).read_text()
        found |= {re.sub(r"\$\{[^}]*\}", "", match).rstrip("?") for match in re.findall(r"[`'\"](/api/[a-z-]+(?:/[a-z-]+)*)", text)}
    return found


def test_every_endpoint_the_ui_calls_exists_in_the_service(db):  # noqa: F811
    app = create_app(make_settings(db), redis=FakeAsyncRedis())
    served = {route.path for route in app.routes if isinstance(route, APIRoute)}
    used = api_paths_used_by_the_ui()
    assert {"/api/login", "/api/logout", "/api/me", "/api/attacks", "/api/stats", "/api/awareness", "/api/wheel",
            "/api/stream", "/api/decoy-hits", "/api/decoy/definition", "/api/decoy/schema", "/api/decoy/validate", "/api/decoy/preview",
            "/api/decoy/versions", "/api/decoy/rollback", "/api/decoy/to-form", "/api/decoy/to-yaml"} <= used
    assert used <= served, used - served


def test_the_ui_uses_the_csrf_header_the_service_expects():
    assert dashboard_main.CSRF_HEADER in (FRONTEND / "src" / "api.js").read_text().lower()  # header names are case-insensitive


# --- what the UI's own code may do -------------------------------------------------------------

FORBIDDEN = [
    (r"\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write", "builds markup from a string"),
    (r"\beval\s*\(|new\s+Function\b|setTimeout\s*\(\s*['\"`]|setInterval\s*\(\s*['\"`]", "runs a string as code"),
    (r"setAttribute\(\s*['\"]style['\"]|\.cssText|\.setAttribute\(\s*['\"]on", "inline style or inline handler"),
    (r"dangerouslySet|\.srcdoc|createContextualFragment|DOMParser", "parses markup"),
    (r"https?://", "talks to something other than this dashboard"),
    (r"localStorage\.setItem\([^)]*(csrf|token|password|session)", "keeps a secret in browser storage"),
    (r"document\.cookie", "touches cookies (the session cookie is HttpOnly on purpose)"),
]


@pytest.mark.parametrize("source", SOURCES, ids=lambda p: p.name)
def test_the_ui_code_never_does_anything_the_csp_or_the_threat_model_forbids(source):
    # Comments may name the things they forbid. Only a `//` that starts a comment counts: the one in `https://` does not.
    code = re.sub(r"(?m)(^|\s)//[^\n]*", " ", source.read_text())
    code = code.replace("http://www.w3.org/2000/svg", "")  # the SVG namespace is a name, not an address anything fetches
    for pattern, why in FORBIDDEN:
        assert not re.search(pattern, code), f"{source.name}: {why}"


def test_the_only_place_that_builds_elements_never_turns_text_into_markup():
    code = (FRONTEND / "src" / "dom.js").read_text()
    assert "createTextNode" in code
    assert "javascript" in code.lower(), "links with a script scheme must be refused"


def test_the_page_needs_no_inline_script_or_style():
    html = (FRONTEND / "index.html").read_text()
    assert not re.search(r"\sstyle\s*=|\son[a-z]+\s*=", html), "inline style or handler attribute"
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>\s*\S", html), "inline script"
    assert not re.search(r"<style", html)


def test_the_stylesheet_loads_nothing_from_outside():
    css = (FRONTEND / "src" / "style.css").read_text()
    assert not re.search(r"@import|url\(\s*['\"]?https?:|@font-face", css)


def test_every_colour_the_ui_uses_comes_from_the_theme_variables():
    css = (FRONTEND / "src" / "style.css").read_text()
    outside = re.sub(r":root[^{]*\{[^}]*\}", "", css)  # the theme blocks themselves may hold hex values
    outside = re.sub(r"@media[^{]*\{\s*:root[^{]*\{[^}]*\}\s*\}", "", outside)
    allowed = {"#fff", "#ffffff"}  # the print rule
    stray = {c for c in re.findall(r"#[0-9a-fA-F]{3,8}\b", outside)} - allowed
    assert not stray, f"colours outside the theme variables: {sorted(stray)}"


def test_both_themes_define_the_same_roles():
    css = (FRONTEND / "src" / "style.css").read_text()

    def roles(block: str) -> set[str]:
        return set(re.findall(r"(--[a-z0-9-]+)\s*:", block))

    light = roles(css[css.index(":root {"):css.index("@media (prefers-color-scheme: dark)")])
    dark_auto = roles(css[css.index("@media (prefers-color-scheme: dark)"):css.index(":root[data-theme='dark']")])
    dark_chosen = roles(css[css.index(":root[data-theme='dark']"):css.index("* { box-sizing")])
    assert dark_auto == dark_chosen, "automatic dark and chosen dark must match"
    assert dark_chosen <= light, "dark overrides only roles that light defines"
    for role in ("--page", "--surface", "--ink", "--ink-2", "--grid", "--baseline", "--series-1", "--series-2", "--series-3", "--series-4"):
        assert role in light and role in dark_chosen, role


# --- the front end's own tests and dependency hygiene -------------------------------------


def test_the_front_end_unit_tests_pass():
    node = subprocess.run(["which", "node"], capture_output=True, text=True).stdout.strip()
    if not node:
        pytest.skip("Node is not installed here (the Docker build runs these tests)")
    result = subprocess.run([node, "--test", *map(str, sorted((FRONTEND / "test").glob("*.test.js")))], cwd=FRONTEND,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-1000:]


def test_front_end_dependencies_are_pinned_exactly_and_locked():
    package = json.loads((FRONTEND / "package.json").read_text())
    for group in ("dependencies", "devDependencies"):
        for name, version in package.get(group, {}).items():
            assert re.fullmatch(r"\d+\.\d+\.\d+", version), f"{name} is not pinned exactly: {version}"
    assert (FRONTEND / "package-lock.json").is_file()
    ignored = subprocess.run(["git", "check-ignore", "-q", "dashboard/frontend/package-lock.json"], cwd=ROOT)
    assert ignored.returncode == 1, "the lockfile must not be git-ignored: it is what pins the build"


def test_build_output_and_node_modules_are_not_committed():
    ignored = (ROOT / ".gitignore").read_text()
    assert "dashboard/static/" in ignored and "dashboard/frontend/node_modules/" in ignored
    docker_ignore = (ROOT / ".dockerignore").read_text()
    assert "**/node_modules" in docker_ignore and ".env" in docker_ignore


def test_the_image_builds_the_ui_in_a_stage_and_ships_no_node():
    text = (ROOT / "dashboard" / "Dockerfile").read_text()
    stages = re.split(r"(?m)^FROM ", text)[1:]
    assert len(stages) == 2
    build, service = stages
    assert build.startswith("node:") and "npm ci" in build and "--ignore-scripts" in build
    assert service.startswith("python:") and not re.search(r"\b(node|nodejs|npm|npx)\b", service.lower())
    assert "COPY --from=ui /static dashboard/static" in service
    assert "rm -rf dashboard/frontend" in service, "the UI's source and lockfile have no business in the running image"
    assert re.search(r"(?m)^USER dashboard", service)


# --- the decoy editor (7d) -------------------------------------------------------------------------------


def strip_comments(text: str) -> str:
    return re.sub(r"(?m)(^|\s)//[^\n]*", " ", text)


@pytest.mark.parametrize("view", ["decoy.js", "decoyForm.js"])
def test_the_decoy_views_never_use_the_native_append_that_prints_null(view):
    """`el.append(null)` puts the text "null" on the page and `el.replaceChildren([a, b])` prints "[object HTMLElement]".
    The page builder's add() and fill() flatten arrays and skip null, so the views must use those."""
    code = strip_comments((FRONTEND / "src" / "views" / view).read_text())
    assert not re.search(r"\.(append|replaceChildren|prepend)\(\s*[^)\s]", code), f"{view}: use add()/fill() from dom.js"


def test_the_page_builder_flattens_arrays_and_skips_empty_children():
    code = (FRONTEND / "src" / "dom.js").read_text()
    assert "export const add" in code and "export const fill" in code
    assert "child === undefined || child === null || child === false" in code and "children.flat(Infinity)" in code


def test_the_editor_lives_in_a_shadow_root_so_the_csp_never_has_to_be_loosened():
    """CodeMirror injects <style> elements into the document; the page forbids those. In a shadow root it uses
    constructable stylesheets, which the policy allows. Taking the shadow root away would break the editor."""
    code = strip_comments((FRONTEND / "src" / "editor.js").read_text())
    assert "attachShadow" in code
    assert "unsafe-inline" not in code and "cspNonce" not in code


def test_the_content_security_policy_stays_strict(ui_client):
    policy = ui_client.get("/").headers["content-security-policy"]
    assert "style-src 'self'" in policy and "script-src 'self'" in policy
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy and "nonce-" not in policy


def test_tab_is_not_trapped_inside_the_editor():
    """A code editor that binds Tab to indent leaves a keyboard user unable to leave it."""
    code = strip_comments((FRONTEND / "src" / "editor.js").read_text())
    assert "indentWithTab" not in code


def test_the_editor_is_labelled_for_screen_readers_and_each_error_is_reachable_without_a_mouse():
    editor = (FRONTEND / "src" / "editor.js").read_text()
    view = (FRONTEND / "src" / "views" / "decoy.js").read_text()
    assert "aria-label" in editor and "label" in editor
    assert "class: 'link-btn', type: 'button'" in view, "errors in the list are real buttons"
    assert "aria-live" in view, "a new result is announced"


def test_nothing_the_editor_shows_comes_from_a_string_that_could_be_markup():
    """The definition text, versions' notes and the preview body are all user-typed or generated; they only ever become text nodes."""
    for name in ("decoy.js", "decoyForm.js"):
        code = strip_comments((FRONTEND / "src" / "views" / name).read_text())
        assert "innerHTML" not in code and "insertAdjacentHTML" not in code and "dangerouslySet" not in code, name


def test_form_output_uses_the_style_of_the_shipped_definition():
    from dashboard.decoy_check import check, to_text
    text = to_text({"app": "d", "fallback": 404, "traps": ["/x-{hex}"],
                    "endpoints": [{"path": "/a", "response": {"type": "list", "count": [2, 5], "item": {"id": {"type": "int", "range": [1, 100]}}}}]})
    assert "traps:\n  - /x-{hex}" in text and "range: [1, 100]" in text and "count: [2, 5]" in text and "fallback: 404" in text
    assert check(text).ok
