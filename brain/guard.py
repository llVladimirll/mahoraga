"""Danger signals: structure that means something, whatever punctuation it is written in.

The per-field profile (``brain.profile``) can say a value is *shaped* like ordinary input. That is not enough
to overrule the pattern model, because many attacks are written in ordinary punctuation: ``; ls -la``,
``/etc/passwd``, ``http://169.254.169.254/``, ``1 UNION SELECT ...``. Before a veto is allowed, every value is
also checked here. If any signal fires, the veto is refused and the model's flag stands.

These are deliberately looser than the fixed rules in ``brain.rules``. A fixed rule blocks, so it must almost
never be wrong. A signal here only withholds a veto, so a false alarm costs nothing beyond the flag the
model had already raised. That lets the patterns be broad (a quote followed by ``or``, a shell separator
followed by a command name, any URL to an address) without hurting anyone.

What is deliberately not here: signals written to catch one corpus. The families covered are the ones in the
training templates and the development corpora (``scripts.eval_corpus``) plus ordinary security knowledge. The
frozen blind set (``scripts.blind_corpus``) was written before this file and must not shape a pattern. One slip
is on record: SMTP command markers (``rcpt to``, ``mail from``, ``bcc``) were added knowing the blind set had an
SMTP family, were found by comparing every word in the guard with the blind set, and were removed again before
the measurement that is reported. ``tests/test_guard.py`` repeats that comparison so it cannot happen silently.

Patterns match text. ``brain.tokens`` adds a second voice that reads the same text as SQL, HTML and shell
would, so a payload written in a way no pattern anticipated (a tag nobody listed, a command name split by quotes)
is still seen. It reports into the same group names, and like the patterns it can only withhold a veto.

Every pattern is applied to text that has been decoded and lower-cased by ``brain.eyes.normalise``, and is
bounded (no unbounded repetition of a group that can overlap itself), so none can be made to run for long.
"""

import re
from collections.abc import Iterable

from brain.eyes import body_parts, normalise
from brain.profile import fields_of
from brain.tokens import parse_signals

MAX_CHARS = 4_000  # what is examined of one value; the models never look further either
_SHELL_COMMANDS = (
    "sh|bash|zsh|dash|cmd|powershell|python\\d?|perl|php|ruby|node|nc|ncat|netcat|telnet|wget|curl|ping|nslookup|dig|"
    "whoami|id|uname|ls|cat|echo|rm|mv|cp|chmod|chown|kill|sudo|env|printenv|ifconfig|ipconfig|ps|find|grep|awk|sed|"
    "tar|nmap|touch|mkdir|tasklist|systeminfo|net|reg"
)
_EVENTS = (
    "error|load|click|dblclick|mouse\\w{2,8}|focus\\w*|blur|key\\w{2,5}|submit|change|toggle|start|begin|show|page\\w{3,8}|"
    "animation\\w{3,8}|input|select|drag\\w{0,6}|touch\\w{3,6}|pointer\\w{2,8}|abort|resize|scroll|wheel|copy|paste|play"
)

# group name -> patterns. A group is reported once however many of its patterns match.
SIGNALS: dict[str, tuple[str, ...]] = {
    "sql": (
        r"\bunion\b[^a-z0-9]{0,40}(?:all\b[^a-z0-9]{0,40})?select\b",
        # select <column list or *> from: English puts a phrase between the two words, SQL puts names
        r"\bselect\s+(?:distinct\s+)?(?:\*|[\w.`\"]+(?:\s*,\s*[\w.`\"]+)*|\w+\s*\([^)]{0,60}\))\s+from\b",
        r"\b(?:insert\s+into|delete\s+from|drop\s+(?:table|database|schema)|truncate\s+table|alter\s+table|update\s+\w{1,40}\s+set)\b",
        r"\b(?:information_schema|sqlite_master|sysobjects|pg_catalog|mysql\.user|xp_cmdshell|load_file|into\s+outfile|"
        r"extractvalue|updatexml|pg_sleep|waitfor\s+delay)\b|\b(?:sleep|benchmark)\s*\(",
        r"['\"`)]\s*(?:union|having|order\s+by|group\s+by|limit)\b",
        # a quote, then or/and, then an operand: "kids' or adults'" has none
        r"['\"`)]\s*(?:or|and)\b\s*(?:['\"`(\d~!-]|not\b|true\b|false\b|null\b|exists\b|sleep\b|\w+\s*(?:=|<>|!=|<|>|like\b))",
        r"['\"`)]\s*(?:--|#|/\*)",
        r"\b(?:or|and)\b\s+[\w'\"]{1,30}\s*(?:=|<>|!=|<|>|like\b)\s*[\w'\"]",
        r";\s*(?:select|insert|update|delete|drop|exec|execute|shutdown|declare)\b",
    ),
    "shell": (
        rf"(?:;|&&|\|\||\||`|\$\(|\n)\s{{0,16}}(?:{_SHELL_COMMANDS})\b",  # bounded: \n then \s* is quadratic on a run of newlines
        r"\b(?:ls|cat|rm|chmod|wget|curl|ping|whoami|uname|id)\s+-[a-z]\b",
        r"\b(?:bash|sh|zsh|cmd(?:\.exe)?|powershell)\s+(?:-c|/c|-command|-enc)\b",
        r"/bin/(?:ba|z|da)?sh\b|\b(?:nc|ncat|netcat)\s+-[a-z]*e\b",
    ),
    "path": (
        r"\.\.[/\\]|\.\.;",
        r"(?:^|[\s'\"=:(,@])[/\\](?:etc|proc|sys|var|usr|bin|sbin|root|home|tmp|dev|opt|boot|windows|winnt)\b",
        r"\b[a-z]:\\(?:windows|winnt|users|boot|program)",
        r"[/\\]\.(?:git|env|svn|ssh|aws|htaccess|htpasswd|ds_store|bash_history)\b",
        r"\b(?:passwd|shadow|win\.ini|boot\.ini|id_rsa|web\.config|wp-config)\b",
    ),
    "url": (
        r"\b(?:gopher|dict|ftps?|ldaps?|file|jar|php|phar|expect|smb|tftp|netdoc|sftp|ssh|telnet|zip|glob)://?",
        r"\bhttps?://[^\s/?#]{0,80}(?:localhost|127\.\d|0\.0\.0\.0|0x[0-9a-f]{2}|10\.\d{1,3}\.|192\.168\.|169\.254\.|"
        r"172\.(?:1[6-9]|2\d|3[01])\.|\[?::1|metadata|internal\b)",
        r"\bhttps?://\d{1,3}(?:\.\d{1,3}){3}",
        r"(?:^|[^\w:/])//[a-z0-9.-]{1,60}\.[a-z]{2,}|^\s*/{3,}|\bhttps?:[^/\s]",
    ),
    "script": (
        r"\b(?:javascript|vbscript|livescript)\s*:|\bdata\s*:\s*text/html",
        rf"\bon(?:{_EVENTS})\s*=",
        r"\b(?:alert|prompt|confirm|eval|settimeout|setinterval|fetch)\s*\(",
        r"\bdocument\s*\.\s*(?:cookie|domain|write|location)|\bwindow\s*\.\s*(?:location|name|open)",
        r"<\s*(?:script|img|svg|iframe|object|embed|body|link|meta|style|details|video|audio|input|form|marquee|base)\b",
    ),
    "code": (
        r"\b(?:exec|eval|system|popen|shell_exec|passthru|proc_open|getruntime|processbuilder|__import__|execsync|spawn)\s*\(",
        r"\bos\s*\.\s*(?:system|popen)|\b(?:subprocess|child_process|java\.lang\.)",
        r"\bimport\s+(?:os|subprocess|socket)\b|\brequire\s*\(\s*['\"]",
        r"\b__\w{2,30}__\b",
    ),
    "payload": (
        r"%n|(?:%[0-9]*\$?[sxdp][^%a-z0-9]{0,3}){2,}|%[0-9]*\$n",
        r"\beyj[a-z0-9_-]{6,}\.[a-z0-9_-]{4,}\.?[a-z0-9_-]*",
        r"\b(?:ro0ab|aced0005)|\bo:\d+:\"|!!python|\bpickle\b",
        r"<!(?:doctype|entity)\b",
        r"\*\)\s*\(",
        r"\b(?:set-cookie|content-type|location)\s*:",
        r"(.)\1{23,}",
    ),
}

_COMPILED = {name: tuple(re.compile(p) for p in patterns) for name, patterns in SIGNALS.items()}


def values_of(path: str, query: str, body: str) -> list[str]:
    """Every value a request carries, as the profile reads them, plus the whole path, query and body.

    The whole parts are included so a payload split across fields, or hidden in a request too complex to read
    as fields, is still looked at.
    """
    try:
        _, fields = fields_of(path, query, body)
        values = [value for _, _, value in fields]
    except ValueError:
        values = []
    return [*values, path, query, body]


def _readable_parts(text: str) -> list[str]:
    """The pieces to read as SQL/HTML/shell. A JSON document is read through its keys and values: the quotes
    that delimit them are JSON, not the user's, and ``{"comment": "delete my account"}`` must not look like
    a quote followed by ``delete``."""
    if text.lstrip()[:1] in ("{", "["):
        return body_parts(text)
    return [text]


def danger(values: Iterable[str]) -> list[str]:
    """The names of the signal groups found in any of ``values``, sorted. Empty means none fired.

    Each value is checked as written and after normalisation, because normalising can change meaning: it
    reads ``%08x`` as a control character, so the format-string signal would never see it.
    """
    found: set[str] = set()
    for value in values:
        clipped = value[:MAX_CHARS]
        for text in {clipped.lower(), normalise(clipped)}:
            for name, patterns in _COMPILED.items():
                if name not in found and any(p.search(text) for p in patterns):
                    found.add(name)
            for part in _readable_parts(text):
                found |= parse_signals(part)  # the same text, read the way SQL, HTML and a shell would read it
    return sorted(found)


def request_danger(path: str, query: str, body: str) -> list[str]:
    """``danger`` for a whole request."""
    return danger(values_of(path, query, body))
