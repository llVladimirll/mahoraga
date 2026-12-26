"""Parse-based danger signals: read a value the way SQL, HTML and a shell would, instead of matching its text.

``brain.guard`` withholds the veto when a value looks dangerous. Its patterns match text, so every new way of
writing the same thing needs a new pattern. A tokenizer asks a different question: *how would the interpreter
read this?* ``'/**/OR/**/1=1`` and ``' or 1 = 1`` and ``'%0aOR%0a1=1`` are different text and one token sequence.

Three small scanners, each a single left-to-right pass:

* **SQL** splits a value into strings, numbers, keywords, operators and comments, then looks for structure
  (``union select``, ``select <columns> from``, a stacked ``; drop``, a tautology such as ``or 1=1``). Like a real
  injection point it is tried three ways: as written, and as if the text came after the first quote, so
  ``O'Brien tea`` (a name) and ``' or 1=1--`` (a break-out) are told apart by what follows the quote.
* **HTML** finds each ``<``, reads the tag and its attributes, and looks for event handlers, script URLs and
  executable elements, whatever the tag is called. It also reads text after a quote as the tail of an
  attribute, which is how ``" onmouseover="...`` escapes one.
* **Shell** splits at separators and substitutions, undoes quote and ``$IFS`` obfuscation in the first word of
  each piece (``c"a"t``, ``cat${IFS}file``), and checks it against known commands.

Everything here only *withholds a veto*; none of it blocks. So like the guard these scanners lean towards
reporting. Each scan is bounded: values are clipped, tokens are capped, and no loop restarts from an earlier
position, so none can be made to run for long.

The vocabulary below (SQL keywords, HTML event names, command names) is general knowledge about these
languages. It was not written with the blind set in view; ``tests/test_guard.py`` checks that.
"""

import re

MAX_CHARS = 4_000
MAX_TOKENS = 400
MAX_TAGS = 60
MAX_ATTRIBUTES = 40
MAX_SEGMENTS = 60

# --- SQL ----------------------------------------------------------------------------------------------------

_LOGIC = frozenset({"and", "or", "xor", "not"})
_KEYWORDS = frozenset({
    "select", "union", "insert", "update", "delete", "drop", "truncate", "alter", "create", "exec", "execute",
    "declare", "from", "where", "having", "group", "order", "limit", "into", "values", "set", "shutdown",
})
_COMPARE = frozenset({"=", "<>", "!=", "<", ">", "<=", ">=", "like", "rlike", "regexp", "is", "in"})
_DANGEROUS_FUNCTIONS = frozenset({
    "sleep", "benchmark", "pg_sleep", "extractvalue", "updatexml", "load_file", "xp_cmdshell", "dbms_pipe",
    "group_concat", "concat_ws",
})
_STATEMENT_STARTERS = frozenset({"select", "insert", "update", "delete", "drop", "exec", "execute", "declare", "shutdown", "union", "truncate", "alter"})
# Clause words that, as the first thing after a quote, read as a break-out. Not "drop", "insert", "update" or "delete":
# those are ordinary verbs ('she said "drop me a line"'), and the real statements (drop table, insert into, delete from,
# update x set) are found by the structure rules whether or not a quote came first.
_AFTER_QUOTE = frozenset({"union", "select", "order", "group", "having", "limit", "exec"})
_DDL_TARGET = frozenset({"table", "database", "schema", "view", "index", "user"})

_NUMBER = re.compile(r"0x[0-9a-f]+|\d+(?:\.\d+)?")
_WORD = re.compile(r"[a-z_@][a-z0-9_$.@]*")
_OPERATOR = re.compile(r"<>|!=|<=|>=|\|\||&&|[=<>~|&+\-*/%^!]")

Token = tuple[str, str]  # (kind, text); kinds: s string, u unterminated string, n number, w word, k keyword,
# l logic word, f function call, o comparison, a other operator, c comment (rest of the value), ; ( ) , x anything else


def _sql_tokens(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(text)
    while i < n and len(tokens) < MAX_TOKENS:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch in "'\"`":
            j = text.find(ch, i + 1)
            if j == -1:
                tokens.append(("u", text[i + 1 :]))
                break
            tokens.append(("s", text[i + 1 : j]))
            i = j + 1
        elif text.startswith(("--", "/*"), i) or ch == "#":
            tokens.append(("c", ""))
            break
        elif m := _NUMBER.match(text, i):
            tokens.append(("n", m.group()))
            i = m.end()
        elif m := _WORD.match(text, i):
            word, i = m.group(), m.end()
            if word in _LOGIC:
                kind = "l"
            elif word in _COMPARE:
                kind = "o"
            elif word in _KEYWORDS:
                kind = "k"
            else:
                j = i
                while j < n and text[j].isspace():
                    j += 1
                kind = "f" if text[j : j + 1] == "(" else "w"
            tokens.append((kind, word))
        elif m := _OPERATOR.match(text, i):
            tokens.append(("o" if m.group() in _COMPARE else "a", m.group()))
            i = m.end()
        else:
            tokens.append((ch if ch in ";()," else "x", ch))
            i += 1
    return tokens


def _operand(kind: str) -> bool:
    return kind in ("n", "s", "w", "f")


def _column_list_then_from(tokens: list[Token], start: int) -> bool:
    """Is what follows ``select`` a list of columns or expressions and then ``from``?

    SQL puts names and commas between the two words. English puts a phrase: "select a size from the list" has two
    barewords side by side, which a column list never does.
    """
    i, stop, expecting = start, min(len(tokens), start + 40), True  # expecting: the next thing should be an operand
    while i < stop:
        kind, text = tokens[i]
        if kind == "k" and text == "from":
            return not expecting
        if expecting:
            if text in ("distinct", "all"):
                pass
            elif kind in ("n", "s", "w", "f") or text == "*":
                expecting = False
            elif kind == "a":
                pass  # a sign in front of an operand
            elif kind == "(":
                i = _skip_group(tokens, i, stop)
                expecting = False
                continue
            else:
                return False
        elif kind == ",":
            expecting = True
        elif kind in ("a", "o") or text == "as":
            expecting = True  # a + b, or an alias after as
        elif kind == "(":
            i = _skip_group(tokens, i, stop)
            continue
        else:
            return False
        i += 1
    return False


def _skip_group(tokens: list[Token], i: int, stop: int) -> int:
    """Index just past the parenthesis that closes the one at ``i`` (or ``stop`` if it never closes)."""
    depth = 0
    while i < stop:
        depth += (tokens[i][0] == "(") - (tokens[i][0] == ")")
        i += 1
        if depth == 0:
            break
    return i


def _sql_structure(tokens: list[Token], after_quote: bool) -> bool:
    """Does this token sequence read as SQL injection? ``after_quote`` means it is the tail past a quote."""
    if after_quote:  # ") or (1=1": the parentheses close what the quote left open
        lead = 0
        while lead < len(tokens) and tokens[lead][0] in ("(", ")"):
            lead += 1
        tokens = tokens[lead:]
    kinds = [kind for kind, _ in tokens]
    words = [text for _, text in tokens]
    size = len(tokens)
    if after_quote and size:
        kind, word = tokens[0]
        if kind == "c":
            return True
        if word in _AFTER_QUOTE and not (word in ("order", "group") and not (size > 2 and words[1] == "by" and _operand(kinds[2]))):
            return True
        if kind == "l" and size > 1 and (tokens[1][0] in ("n", "s", "(", "f") or words[1] in ("true", "false", "null", "not", "exists")):
            return True
        if word == "||" and size > 1 and _operand(kinds[1]):
            return True  # ' || 'x, a concatenation that closes the string and opens another
    for i, (kind, word) in enumerate(tokens):
        nxt = words[i + 1] if i + 1 < size else ""
        if kind == "f" and word in _DANGEROUS_FUNCTIONS:
            return True
        if kind == "k":
            if word == "union" and (nxt == "select" or (nxt == "all" and words[i + 2 : i + 3] == ["select"])):
                return True
            if word == "select" and _column_list_then_from(tokens, i + 1):
                return True
            if word == "having" and i + 3 < size and _operand(kinds[i + 1]) and kinds[i + 2] == "o" and _operand(kinds[i + 3]):
                return True
            if word == "order" and nxt == "by" and i + 2 < size and kinds[i + 2] == "n":
                return True
            if word == "drop" and nxt in _DDL_TARGET:
                return True
            if word in ("truncate", "alter") and nxt == "table":
                return True
            if word == "insert" and nxt == "into":
                return True
            if word == "delete" and nxt == "from":
                return True
            if word == "update" and i + 2 < size and kinds[i + 1] in ("w", "s") and words[i + 2] == "set":
                return True
        if kind == ";" and nxt in _STATEMENT_STARTERS:
            return True
        if kind == "l" and _tautology(tokens, i, after_quote):
            return True
    return False


def _tautology(tokens: list[Token], i: int, after_quote: bool) -> bool:
    """``or 1=1``, ``and 'a'='a'``, ``or 1--``: a logic word that follows a value, then a comparison or a comment.

    Written as ordinary text ("a < b and b > c") the words around it are barewords. As SQL it follows a number or
    a string (``1 or 1=1``, ``'x' or 'a'='a'``), or the text right after a quote.
    """
    if not ((i > 0 and tokens[i - 1][0] in ("n", "s", ")")) or (after_quote and i == 0)):
        return False
    rest = tokens[i + 1 : i + 4]
    if len(rest) == 3 and _operand(rest[0][0]) and rest[1][0] == "o" and _operand(rest[2][0]):
        return True
    return len(rest) >= 2 and rest[0][0] in ("n", "s") and rest[1][0] in ("c", ";")


def sql_signal(text: str) -> bool:
    """Does ``text`` (lower-cased, whitespace collapsed) read as SQL, as written or after its first quote?"""
    text = text[:MAX_CHARS].lower()
    if _sql_structure(_sql_tokens(text), False):
        return True
    for quote in ("'", '"', "`"):  # the text after the first quote: what an injection would continue with
        at = text.find(quote)
        if at != -1 and _sql_structure(_sql_tokens(text[at + 1 :]), True):
            return True
    return False


# --- HTML ---------------------------------------------------------------------------------------------------

_EVENT_NAMES = frozenset({
    "abort", "animationend", "animationiteration", "animationstart", "auxclick", "beforeinput", "beforeprint",
    "beforetoggle", "beforeunload", "begin", "blur", "canplay", "canplaythrough", "change", "click", "close",
    "contextmenu", "copy", "cut", "dblclick", "drag", "dragend", "dragenter", "dragleave", "dragover", "dragstart",
    "drop", "durationchange", "ended", "error", "focus", "focusin", "focusout", "formdata", "hashchange",
    "input", "invalid", "keydown", "keypress", "keyup", "load", "loadeddata", "loadedmetadata", "loadstart",
    "message", "mousedown", "mouseenter", "mouseleave", "mousemove", "mouseout", "mouseover", "mouseup",
    "mousewheel", "offline", "online", "pagehide", "pageshow", "paste", "pause", "play", "playing", "pointercancel",
    "pointerdown", "pointerenter", "pointerleave", "pointermove", "pointerout", "pointerover", "pointerup",
    "popstate", "progress", "ratechange", "repeat", "reset", "resize", "scroll", "search", "seeked", "seeking",
    "select", "show", "slotchange", "stalled", "submit", "suspend", "timeupdate", "toggle",
    "touchcancel", "touchend", "touchmove", "touchstart", "transitionend", "unload", "volumechange", "waiting", "wheel",
})
_EXECUTABLE_TAGS = frozenset({"script", "iframe", "object", "embed", "applet", "frame", "frameset", "base", "isindex"})
_URL_ATTRIBUTES = frozenset({"href", "src", "action", "formaction", "data", "xlink:href", "poster", "ping", "codebase"})
_SCRIPT_SCHEMES = ("javascript:", "vbscript:", "livescript:", "data:text/html", "data:image/svg", "data:application")
_STRIP_IN_SCHEME = re.compile(r"[\x00-\x20\x7f]+")
_TAG_START = re.compile(r"</?([a-z][a-z0-9:_-]{0,30})")
_ATTRIBUTE_NAME = re.compile(r"[^\s=/>\"'`]+")


def _attributes(text: str, i: int) -> list[tuple[str, str]]:
    """Read ``name=value`` pairs from ``text[i:]`` up to ``>``; a missing ``>`` just ends at the end of the text."""
    found: list[tuple[str, str]] = []
    n = len(text)
    while i < n and len(found) < MAX_ATTRIBUTES:
        while i < n and (text[i].isspace() or text[i] == "/"):
            i += 1
        if i >= n or text[i] == ">":
            break
        m = _ATTRIBUTE_NAME.match(text, i)
        if not m:
            i += 1  # a stray quote or backtick; step over it
            continue
        name, i = m.group(), m.end()
        while i < n and text[i].isspace():
            i += 1
        value = ""
        if i < n and text[i] == "=":
            i += 1
            while i < n and text[i].isspace():
                i += 1
            if i < n and text[i] in "'\"`":
                end = text.find(text[i], i + 1)
                end = n if end == -1 else end
                value, i = text[i + 1 : end], end + 1
            else:
                end = i
                while end < n and not text[end].isspace() and text[end] != ">":
                    end += 1
                value, i = text[i:end], end
        found.append((name, value))
    return found


def _bad_attribute(name: str, value: str, strict_events: bool) -> bool:
    """``strict_events`` is for text that is not known to be inside a tag: only real event names count there."""
    if name.startswith("on") and len(name) > 3:
        if not strict_events or name[2:] in _EVENT_NAMES:
            return True
    if name in _URL_ATTRIBUTES or name == "style":
        compact = _STRIP_IN_SCHEME.sub("", value)
        if compact.startswith(_SCRIPT_SCHEMES) or (name == "style" and ("expression(" in compact or "javascript:" in compact)):
            return True
    return False


def html_signal(text: str) -> bool:
    """Does ``text`` contain an element or attribute a browser would run?"""
    text = text[:MAX_CHARS].lower()
    start = 0
    for _ in range(MAX_TAGS):
        at = text.find("<", start)
        if at == -1:
            break
        start = at + 1
        m = _TAG_START.match(text, at)
        if not m:
            continue
        if m.group(1) in _EXECUTABLE_TAGS:
            return True
        if any(_bad_attribute(name, value, False) for name, value in _attributes(text, m.end())):
            return True
    for quote in ('"', "'"):  # text after a quote, read as the rest of an attribute list
        at = text.find(quote)
        if at != -1 and any(_bad_attribute(name, value, True) for name, value in _attributes(text, at + 1)):
            return True
    return False


# --- shell --------------------------------------------------------------------------------------------------

_COMMANDS = frozenset({
    "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "cmd", "powershell", "pwsh", "python", "python2", "python3",
    "perl", "php", "ruby", "node", "nc", "ncat", "netcat", "telnet", "wget", "curl", "ping", "nslookup", "dig",
    "whoami", "id", "uname", "ls", "cat", "tac", "head", "tail", "more", "less", "echo", "rm", "mv", "cp", "chmod",
    "chown", "kill", "sudo", "su", "env", "printenv", "ifconfig", "ipconfig", "ps", "find", "grep", "awk", "sed",
    "tar", "nmap", "touch", "mkdir", "tasklist", "systeminfo", "net", "reg", "base64", "xxd", "bc", "dd", "nohup",
})
_NO_ARGUMENT_NEEDED = frozenset({"whoami", "id", "uname", "ifconfig", "ipconfig", "tasklist", "systeminfo", "printenv", "env", "ps"})
_SEGMENT_SPLIT = re.compile(r"\$\(|&&|\|\||[;|&`\n]")
_IFS = re.compile(r"\$\{?ifs\}?(?:\$9)?")
_BRACE_COMMAND = re.compile(r"\{\s*([a-z0-9_./-]{1,30})\s*,")


def _clean_word(word: str) -> str:
    """Undo the tricks that hide a command name: quotes, backslashes, empty expansions, a leading path."""
    word = word.replace("$@", "").replace("$*", "").replace("${}", "")
    word = re.sub(r"['\"\\]", "", word)
    return word.rstrip(")}").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]


def shell_signal(text: str) -> bool:
    """Does ``text`` hold a command after a separator or substitution, however its name is written?"""
    text = _IFS.sub(" ", text[:MAX_CHARS].lower())
    if m := _BRACE_COMMAND.search(text):
        if _clean_word(m.group(1)) in _COMMANDS:
            return True
    pieces = _SEGMENT_SPLIT.split(text, maxsplit=MAX_SEGMENTS)
    for piece in pieces[1:]:  # the first piece is what came before any separator: that is just text
        words = piece.split()
        if not words:
            continue
        first = _clean_word(words[0].lstrip("{"))
        if first in _COMMANDS and (len(words) > 1 or first in _NO_ARGUMENT_NEEDED):
            return True
    return False


# --- all three ----------------------------------------------------------------------------------------------

def parse_signals(text: str) -> set[str]:
    """Names of the guard's signal groups that the parse finds in ``text``: ``sql``, ``script``, ``shell``."""
    found: set[str] = set()
    if sql_signal(text):
        found.add("sql")
    if html_signal(text):
        found.add("script")
    if shell_signal(text):
        found.add("shell")
    return found


# Every word the scanners know, for the test that checks nothing was added because a blind family needed it.
VOCABULARY: frozenset[str] = (
    _LOGIC | _KEYWORDS | _DANGEROUS_FUNCTIONS | _DDL_TARGET | _EVENT_NAMES | _EXECUTABLE_TAGS | _COMMANDS
    | frozenset(s.rstrip(":") for s in _SCRIPT_SCHEMES) | _URL_ATTRIBUTES
)
