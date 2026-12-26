"""The secret-file rule: scanners ask for ``/.env`` and ``/backup.sql`` by name, and nothing legitimate does."""

import pytest

from brain import datagen
from brain.rules import SECRET_FILE_RULE, match_request
from tests.test_brain_gate import settings  # noqa: F401  (fixture)
from tests.test_decoy_routing import UPSTREAM_BODY, Rig

PROBES = [
    # credentials and environment files, as scanners spell them
    "/.env", "/.ENV", "//.env", "/./.env", "/a/b/.env.local", "/.env.production", "/.env.bak", "/%2eenv", "/%252eenv",
    "/.env;.png", "/.env%00.png", "/x/..;/.env", "\\.env", "/config/.env",
    # version control, editors and tool settings
    "/.git", "/.git/", "/.git/config", "/.git/HEAD", "/.git%2fconfig", "/app/.git/logs/HEAD", "/.gitconfig", "/.git-credentials",
    "/.svn/entries", "/.hg/store", "/.bzr/branch-format", "/.idea/workspace.xml", "/.vscode/settings.json",
    "/.DS_Store", "/.htaccess", "/.htpasswd", "/.npmrc", "/.pypirc", "/.netrc", "/.pgpass", "/.bash_history",
    # keys and cloud credentials
    "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa", "/id_ed25519", "/.kube/config", "/.docker/config.json", "/authorized_keys",
    "/server.pfx", "/keystore.jks", "/vault.kdbx", "/terraform.tfstate", "/terraform.tfvars",
    # application configuration
    "/wp-config.php", "/wp-config.php.bak", "/wp-config.php~", "/web.config", "/appsettings.json", "/appsettings.Production.json",
    "/credentials.json", "/config/database.yml", "/config/secrets.yml", "/service-account.json", "/local_settings.py",
    # dumps, backups and leftovers
    "/backup.sql", "/db.sql", "/dump.sql", "/dump.sql.gz", "/data.sqlite3", "/app.mdb", "/backup.zip", "/site.zip", "/www.tar.gz",
    "/wwwroot.7z", "/ftp/package.json.bak", "/index.php.swp", "/index.php.orig", "/page.php~", "/BACKUP.SQL",
]

ORDINARY = [
    "/", "/index.html", "/rest/products/search", "/api/Products/1", "/rest/products/1/reviews", "/api/Challenges", "/rest/user/whoami",
    "/rest/admin/application-version", "/ftp", "/ftp/legal.md", "/ftp/acquisitions.md", "/socket.io/", "/metrics", "/main.js",
    "/assets/i18n/en.json", "/assets/public/images/products/apple_juice.jpg", "/favicon.ico", "/robots.txt", "/sitemap.xml",
    # dot-folders that are meant to be public, or are not secrets
    "/.well-known/security.txt", "/.well-known/acme-challenge/abc123", "/.well-known/openid-configuration", "/.github/workflows/ci.yml",
    # words that merely contain a risky one
    "/api/environment", "/api/envelopes", "/blog/how-to-backup-your-database", "/products/backup-camera", "/docs/id_rsa-tutorial",
    "/id_rsa.pub", "/users/~alice", "/api/sql", "/learn/sql-basics", "/downloads/release-1.2.zip", "/api/keys", "/rest/config",
    # a name only counts at the start of a path segment, and `.env` only when it is the whole extension
    "/.environment", "/.envelope.png", "/downloads/website.zip", "/downloads/mydb.zip", "/static/app.env.js", "/docs/myid_rsa-notes",
]


@pytest.mark.parametrize("path", PROBES)
def test_a_secret_file_is_refused(path):
    rule = match_request(path, "", [])
    assert rule is not None and rule.id == "secret-file", path


@pytest.mark.parametrize("path", ORDINARY)
def test_an_ordinary_path_is_left_alone(path):
    assert match_request(path, "", []) is None, path


def test_the_rule_reads_the_path_only():
    """The same words in a search, a comment or a body are ordinary writing, and must not block the person typing them."""
    for query in ("q=.env", "q=how to read a .env file", "q=backup.sql", "q=%2eenv", "q=id_rsa", "file=.git/config"):
        assert match_request("/rest/products/search", query, []) is None, query
    for body in ('{"comment": "put your secrets in .env, not in git"}', "my backup.sql is huge", ".htaccess question"):
        assert match_request("/api/Feedbacks", "", [body]) is None, body


def test_a_trap_can_switch_the_rule_off_for_its_own_request():
    trap = "/ftp/backup-3f9a1c.sql.bak"
    assert match_request(trap, "", []).id == "secret-file"
    assert match_request(trap, "", [], secret_files=False) is None
    # switching it off does not weaken the other rules
    assert match_request("/x", "q=' UNION SELECT 1--", [], secret_files=False).id == "sqli-union-select"


def test_the_rule_is_a_fixed_rule_with_a_stable_name():
    assert SECRET_FILE_RULE.id == "secret-file"


def test_the_traffic_the_generator_makes_never_looks_like_a_secret_file():
    paths = {s.path for s in datagen.generate(seed=3, scale=0.05) if s.label == 0}
    assert len(paths) > 20
    assert [p for p in sorted(paths) if SECRET_FILE_RULE.pattern.search(p.lower())] == []


# --- in the Gate -------------------------------------------------------------------------------------------------

def test_the_gate_blocks_a_probe_logs_it_and_counts_a_strike(settings):  # noqa: F811
    with Rig(settings, mode="off", brain_mode="shadow") as rig:
        assert rig.get("/.env").status_code == 403
        assert rig.get("/backup.sql").status_code == 403
        assert rig.get("/.git/config").status_code == 403  # the third strike
        assert rig.get("/rest/products/search?q=apple").status_code == 403  # banned now (ban_after_blocks is 3)
    assert rig.upstream.paths == []
    assert rig.rows()[:3] == [("secret-file", "blocked", None)] * 3


def test_the_gate_forwards_the_public_dot_folder(settings):  # noqa: F811
    with Rig(settings, mode="off", brain_mode="shadow") as rig:
        response = rig.get("/.well-known/security.txt")
    assert response.text == UPSTREAM_BODY and rig.rows() == []


def test_every_shipped_trap_is_still_a_trap_and_not_a_secret_file_block(settings):  # noqa: F811
    """A trap is a file a scanner goes looking for, so it often looks like a secret file. It must still be answered
    by the decoy and recorded as the strongest evidence, not turned into a plain 403."""
    with Rig(settings, mode="on") as probe:
        traps = list(probe.decoy.trap_paths)
    assert any(SECRET_FILE_RULE.pattern.search(t.lower()) for t in traps), "no shipped trap looks like a secret file: this test checks nothing"
    for trap in traps:
        with Rig(settings, mode="on") as rig:
            response = rig.get(trap)
        assert response.status_code == 200 and UPSTREAM_BODY not in response.text, trap
        rows = rig.rows()
        assert ("decoy:trap", "trap-hit", "attacker-confirmed") in rows, trap
        assert all(rule != "secret-file" for rule, _, _ in rows), trap
