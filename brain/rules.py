"""Keyword/pattern rules: instant checks for well-known attack shapes.

Rules are generic and public; they carry no tuned thresholds. Text is
normalised by Eyes first, so encodings and obfuscation do not hide a payload.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from brain.eyes import normalise, normalise_detailed

MAX_INSPECTED_CHARS = 65_536


@dataclass(frozen=True)
class Rule:
    """A named regex that flags one attack family."""

    id: str
    pattern: re.Pattern[str]


def _rule(rule_id: str, regex: str) -> Rule:
    return Rule(rule_id, re.compile(regex, re.IGNORECASE))


RULES: tuple[Rule, ...] = (
    _rule("sqli-union-select", r"union\s+(all\s+)?select"),
    _rule("sqli-tautology", r"['\"]\s*or\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+"),
    _rule("sqli-comment-tail", r"['\"]\s*(--|#|;\s*--)"),
    _rule("sqli-time-based", r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay"),
    _rule("xss-script-tag", r"<\s*/?\s*script"),
    _rule("xss-event-handler", r"\bon(error|load|click|mouseover|focus)\s*="),
    _rule("xss-javascript-uri", r"javascript\s*:"),
    _rule("path-traversal", r"\.\.[/\\]"),
    _rule("cmd-injection", r"[;|&`]\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b|\$\("),
    _rule(
        "path-traversal-absolute",
        r"(?:^|[^\w])(?:/etc/(?:passwd|shadow|group|sudoers)|/proc/(?:self|\d+)\b|/root/\.ssh"
        r"|/var/log/|/windows/(?:win\.ini|system32)|boot\.ini)"
        r"|\b(?:file|php|phar|expect|gopher)://|\b[a-z]:[\\/]+windows",
    ),
    _rule(  # server-side template injection: arithmetic or internals inside template braces
        "ssti",
        r"\{\{[^}{]{0,80}(?:\d+\s*[*+/-]\s*\d+|__\w+__|\bconfig\b|\bself\b|lipsum|cycler|joiner|namespace|\brequest\b)[^}]{0,80}\}\}"
        r"|[$#]\{\s*\d+\s*[*+/-]\s*\S+\s*\}|<%[=-]?[^%]{1,60}%>",
    ),
    _rule(  # Log4Shell and its obfuscated forms
        "log4shell",
        r"\$\{[^}]*(?:jndi|lower|upper|env|sys)\s*:|ndi\s*:\s*(?:ldaps?|rmi|dns|iiop)\s*:?//",
    ),
    _rule(  # MongoDB-style operators smuggled into a query or JSON value
        "nosql-operator",
        r"(?:^|[\[{\"'\s,])\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|not|nor)(?=$|[\"'\]\s:=,}])",
    ),
    _rule("ldap-injection", r"\*\)\(|\)\(\||\)\(&|\)\(\w+=|\(\|\(\w+=|\(&\(\w+="),
    _rule(
        "deserialization",
        r"(?<![a-z0-9+/])ro0ab[a-z0-9+/]{6,}|\b[oa]:\d+:\"?[\w\\]*\"?:\d+:\{|\baced0005|!!python/object|\bpickle\.loads?\b",
    ),
    _rule(  # code evaluated on the server
        "code-injection",
        r"\b(?:eval|passthru|popen|shell_exec|proc_open)\s*\(|\b(?:system|exec)\s*\(\s*['\"$]"
        r"|__import__\s*\(|\bbase64_decode\s*\(|\bos\.(?:system|popen)\b|\bsubprocess\.|<\?(?:php|=)"
        r"|\bchild_process\b|\bruntime\.getruntime\(\)",
    ),
    _rule(  # server-side request forgery: internal addresses and unusual URL schemes
        "ssrf",
        r"\bhttps?://(?:localhost|127\.|0\.0\.0\.0|\[::1?\]|169\.254\.|metadata\.google\.internal"
        r"|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)|\b(?:gopher|dict|ldaps?|jar|netdoc|tftp)://",
    ),
    _rule("xxe", r"<!(?:doctype|entity)\b|\bsystem\s+['\"]\s*(?:file|https?|ftp|php)://"),
    _rule(  # prototype pollution: a key or path that reaches an object's prototype
        "prototype-pollution",
        # `__proto__` is never meant to be sent by a client. It is matched as a bare substring, with no word boundary, so
        # `__pro__proto__to__` (made to survive a filter that removes it once) is caught too.
        r"__proto__"
        # `constructor.prototype`, `constructor[prototype]`, `["constructor"]["prototype"]` and `"constructor": {"prototype"`
        r"|(?<![\w$])constructor['\"]?\]?\s*(?:[.\[]|:\s*\{)\s*['\"]?prototype\b",
    ),
)


def match_request(path: str, query: str, bodies: list[str], extra: Sequence[Rule] = (), *,
                  secret_files: bool = True) -> Rule | None:
    """Run every rule on a request.

    A line break in the path or query is always an attack (CRLF / header injection);
    in a body it is ordinary text, so only path and query are checked for it.
    A request for a secret file (``SECRET_FILE_RULE``) is judged on the path alone. Pass
    ``secret_files=False`` when a trap path already fired: a trap is, by design, a file a scanner
    goes looking for, so the rule that describes such files must not pre-empt it.
    ``extra`` are learned rules, tried only after the fixed ones.
    """
    for part in (path, query):
        if normalise_detailed(part[:MAX_INSPECTED_CHARS]).line_breaks:
            return CRLF_RULE
    if secret_files and SECRET_FILE_RULE.pattern.search(normalise(path[:MAX_INSPECTED_CHARS])):
        return SECRET_FILE_RULE
    return match_rules(path, query, *bodies, extra=extra)


CRLF_RULE = Rule("crlf-injection", re.compile(r"(?!)"))  # never matches text; used by match_request

# Files that are never meant to be served: credentials, version-control folders, dumps, backups and editor leftovers.
# Scanners ask for them by name, so this looks at the path only: in a query or a body the same text
# (".env", "backup.sql") is ordinary writing, and a person searching for it would be blocked. It matches a path
# segment that starts with the name, so `/.well-known/`, `/.github/` and `/api/environment` are left alone.
_SEGMENT = r"(?:^|[/\\;])"
_SECRET_FILE = (
    rf"{_SEGMENT}(?:"
    r"\.env(?![a-z0-9])"                                                    # .env, .env.local, .env.bak
    r"|\.(?:git|svn|hg|bzr)(?:[/\\;]|$)"                                    # the folders, not .github or .gitignore
    r"|\.git(?:config|-credentials)\b"
    r"|\.(?:aws|ssh|kube|gnupg|azure|idea|vscode)(?:[/\\;]|$)"
    r"|\.docker[/\\]config\.json"
    r"|\.(?:ds_store|htaccess|htpasswd|npmrc|pypirc|netrc|pgpass|dockercfg|bash_history|zsh_history|mysql_history|viminfo)\b"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)(?![\w-]|\.pub)|authorized_keys\b"
    r"|wp-config(?![\w-])|web\.config\b|local_settings\.py\b|terraform\.tfvars\b"
    r"|appsettings(?:\.[\w-]+)?\.json\b"
    r"|(?:database|secrets?|credentials|service[-_]?account[\w-]*)\.(?:ya?ml|json|xml|ini|toml|txt|properties)\b"
    r")"
    r"|\.(?:sql|sqlite3?|mdb|bak|swp|swo|orig|kdbx|pfx|p12|jks|tfstate)(?:\.(?:gz|zip|bz2|xz|7z))?(?:;|$)"  # dumps, backups, leftovers
    rf"|{_SEGMENT}(?:backup|dump|database|db|www|wwwroot|webroot|site)\.(?:zip|tar|tgz|gz|rar|7z)(?:\.gz)?(?:;|$)"  # the usual archive names
    r"|[^/\\;]~(?:;|$)"                                                     # editor backups: index.php~
)
SECRET_FILE_RULE = Rule("secret-file", re.compile(_SECRET_FILE, re.IGNORECASE))  # used by match_request, on the path only


def match_rules(*parts: str, extra: Sequence[Rule] = ()) -> Rule | None:
    """Return the first rule matched by any of ``parts`` (path, query, body...).

    Fixed rules win over ``extra`` (learned) rules, whichever part they match in.
    """
    texts = [normalise(part[:MAX_INSPECTED_CHARS]) for part in parts]
    for rules in (RULES, extra):
        for text in texts:
            for rule in rules:
                if rule.pattern.search(text):
                    return rule
    return None
