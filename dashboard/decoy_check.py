"""Checking a decoy definition before it is saved: syntax, safety, schema and a dry run.

Everything an editor needs to point at a mistake is a *line number*. PyYAML gives marks for
syntax errors; the decoy's own validator (``decoy.schema.parse_definition``, the same code the
decoy and the Gate run) names the field in words, such as ``endpoint /api/x.price``, so
``locate`` walks the parsed YAML tree to find the line that words refers to.

Checks, in order. Later ones run only if the earlier ones pass:

1. size and encoding; one YAML document; valid YAML syntax;
2. safety rules the schema does not need but a hand-edited file does: no anchors or aliases
   (a few lines of them can expand to gigabytes), no duplicate keys (YAML silently keeps the
   last one), limits on nesting and size;
3. the schema itself;
4. a dry run: every endpoint is rendered once with a throwaway key, and its response is run
   through Exit Guard, because decoy answers leave through it like any other response.
"""

import re
import secrets
import time
from dataclasses import dataclass, field

import yaml

from decoy.backend import DecoyRequest
from decoy.faker_backend import FakerDecoy
from decoy.schema import MAX_FILE_BYTES, Definition, DefinitionError, Static, parse_definition
from exit_guard.guard import ExitGuard, GuardLimits

MAX_EVENTS = 20_000
MAX_DEPTH = 24
SLOW_RENDER_MS = 500
PREVIEW_BYTES = 40_000
_PARAM = re.compile(r"\{(\w+)\}")


@dataclass(frozen=True)
class Issue:
    """One problem. ``line`` and ``column`` start at 1; None when it is not about one place."""

    kind: str  # syntax | safety | limit | schema | render | exit-guard
    message: str
    line: int | None = None
    column: int | None = None

    def as_dict(self) -> dict:
        return {"kind": self.kind, "message": self.message, "line": self.line, "column": self.column}


@dataclass
class Report:
    errors: list[Issue] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)
    summary: dict | None = None
    samples: list[dict] = field(default_factory=list)  # one per endpoint from the dry run

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict:
        return {"ok": self.ok, "errors": [i.as_dict() for i in self.errors], "warnings": [i.as_dict() for i in self.warnings],
                "summary": self.summary, "samples": self.samples}


class PreviewError(ValueError):
    """The text could not be previewed; ``report`` says why."""

    def __init__(self, report: Report) -> None:
        super().__init__("the definition has errors")
        self.report = report


# --- reading the YAML ---------------------------------------------------------------------


def _mark(error: yaml.YAMLError) -> tuple[int | None, int | None]:
    mark = getattr(error, "problem_mark", None) or getattr(error, "context_mark", None)
    return (mark.line + 1, mark.column + 1) if mark else (None, None)


def _syntax_issue(error: yaml.YAMLError) -> Issue:
    problem = getattr(error, "problem", None) or str(error).splitlines()[0]
    context = getattr(error, "context", None)
    line, column = _mark(error)
    return Issue("syntax", f"{context}: {problem}" if context and context not in problem else str(problem), line, column)


def _scan(text: str) -> list[Issue]:
    """One pass over the YAML events, before anything is built from them."""
    issues: list[Issue] = []
    depth = events = documents = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            events += 1
            if events > MAX_EVENTS:
                return issues + [Issue("limit", f"the definition has more than {MAX_EVENTS:,} YAML items")]
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
                if documents > 1:
                    issues.append(Issue("syntax", "only one YAML document is allowed (remove the extra '---')",
                                        event.start_mark.line + 1, event.start_mark.column + 1))
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
                issues.append(Issue("safety", "anchors and aliases (&name, *name) are not allowed: repeat the text instead",
                                    event.start_mark.line + 1, event.start_mark.column + 1))
            if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                if depth > MAX_DEPTH:
                    return issues + [Issue("limit", f"nested more than {MAX_DEPTH} levels deep",
                                           event.start_mark.line + 1, event.start_mark.column + 1)]
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
    except yaml.YAMLError as error:
        return [_syntax_issue(error)]
    return issues


def _duplicate_keys(node: yaml.Node) -> list[Issue]:
    issues: list[Issue] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, yaml.MappingNode):
            seen: set[str] = set()
            for key, value in current.value:
                if isinstance(key, yaml.ScalarNode):
                    if key.value in seen:
                        issues.append(Issue("safety", f"duplicate key '{key.value}': the later one would silently win",
                                            key.start_mark.line + 1, key.start_mark.column + 1))
                    seen.add(key.value)
                stack.append(value)
        elif isinstance(current, yaml.SequenceNode):
            stack.extend(current.value)
    return issues


def load(text: str) -> tuple[object, yaml.Node | None, list[Issue]]:
    """Parse ``text``: (python data, YAML tree, problems). Data and tree are None when there are problems."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        return None, None, [Issue("limit", f"larger than {MAX_FILE_BYTES:,} bytes")]
    issues = _scan(text)
    if issues:
        return None, None, issues
    try:
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        if node is None:
            return None, None, [Issue("syntax", "the definition is empty", 1, 1)]
        issues = _duplicate_keys(node)
        if issues:
            return None, None, issues
        return yaml.safe_load(text), node, []
    except yaml.YAMLError as error:
        return None, None, [_syntax_issue(error)]


# --- from a schema message to a line ---------------------------------------------------------


def _get(node: yaml.Node | None, key: str) -> tuple[yaml.Node, yaml.Node] | None:
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
                return key_node, value_node
    return None


def _position(node: yaml.Node) -> tuple[int, int]:
    return node.start_mark.line + 1, node.start_mark.column + 1


def _item_with(sequence: yaml.Node | None, key: str | None, value: str) -> yaml.Node | None:
    """The item of a sequence that is ``value`` (a scalar item) or has ``key: value`` (a mapping item)."""
    if not isinstance(sequence, yaml.SequenceNode):
        return None
    for item in sequence.value:
        scalar = item if key is None else (_get(item, key) or (None, None))[1]
        if isinstance(scalar, yaml.ScalarNode) and scalar.value == value:
            return item
    return None


def _descend(start: yaml.Node, segments: list[str]) -> tuple[int, int]:
    """Follow dotted field names down a response; the schema's names skip the ``fields`` layer, the YAML does not."""
    best, node = start, start
    for name in segments:
        found = _get(node, name) or _get((_get(node, "fields") or (None, None))[1], name)
        if not found:
            break
        best, node = found
    return _position(best)


def locate(root: yaml.Node, message: str) -> tuple[int, int] | None:
    """The line and column a schema error message is about, or None if it cannot be told."""
    where, _, rest = message.partition(": ")
    detail = rest or message

    if where.startswith("endpoint "):
        name = where[len("endpoint "):]
        endpoints = (_get(root, "endpoints") or (None, None))[1]
        if name.isdigit() and isinstance(endpoints, yaml.SequenceNode) and int(name) < len(endpoints.value):
            return _position(endpoints.value[int(name)])
        paths = [(item, (_get(item, "path") or (None, None))[1]) for item in (endpoints.value if isinstance(endpoints, yaml.SequenceNode) else [])]
        candidates = [(len(p.value), item, p.value) for item, p in paths if isinstance(p, yaml.ScalarNode) and name.startswith(p.value)]
        if not candidates:
            return None
        _, endpoint, path = max(candidates, key=lambda c: c[0])
        segments = [s for s in name[len(path):].split(".") if s]
        if segments:
            response = (_get(endpoint, "response") or (None, endpoint))[1]
            return _descend(response, segments)
        for key in ("status", "method", "headers"):
            if detail.startswith(key) and _get(endpoint, key):
                return _position(_get(endpoint, key)[0])
        response = _get(endpoint, "response")
        if response:  # "count must be...", "'armed_body' must be...": the key the message starts with, or quotes
            for word in (re.match(r"(\w+)", detail), re.search(r"'(\w+)'", detail)):
                if word and _get(response[1], word.group(1)):
                    return _position(_get(response[1], word.group(1))[0])
        return _position(endpoint)

    match = re.match(r"collection '([^']+)'(?:, field '([^']+)')?", where)
    if match:
        collection = _get((_get(root, "collections") or (None, None))[1], match.group(1))
        if collection and match.group(2):
            field_ = _get((_get(collection[1], "fields") or (None, None))[1], match.group(2))
            return _position((field_ or collection)[0])
        return _position((collection or _get(root, "collections") or (root, root))[0])

    match = re.match(r"trap '([^']*)'", message)
    if match:
        for list_name in ("traps", "armed_traps"):
            item = _item_with((_get(root, list_name) or (None, None))[1], None, match.group(1))
            if item is not None:
                return _position(item)
    if "'traps' and 'armed_traps'" in message and _get(root, "traps"):
        return _position(_get(root, "traps")[0])

    for key in ("fallback", "not_found"):
        if where.startswith(key) and _get(root, key):
            return _position(_get(root, key)[0])
    if where == "definition" and detail.startswith("headers") and _get(root, "headers"):
        return _position(_get(root, "headers")[0])
    quoted = re.match(r"'(\w+)' must be", message)
    if quoted and _get(root, quoted.group(1)):
        return _position(_get(root, quoted.group(1))[0])
    return None


# --- the check --------------------------------------------------------------------------------


def _summary(definition: Definition) -> dict:
    return {
        "app": definition.app, "fallback": definition.fallback,
        "endpoints": [{"path": e.path, "methods": sorted(e.methods), "status": e.status, "static": isinstance(e.response, Static)}
                      for e in definition.endpoints],
        "traps": len(definition.trap_templates), "armed_traps": len(definition.armed_trap_templates),
        "collections": sorted(definition.collections), "honeytokens": definition.track_honeytokens,
    }


def _throwaway_decoy(definition: Definition) -> FakerDecoy:
    """A decoy on a key that exists only for this call: the real install key never reaches the dashboard."""
    return FakerDecoy(definition, secrets.token_bytes(32))


def _sample_path(path: str) -> str:
    return _PARAM.sub("1", path)


def _dry_run(definition: Definition, report: Report) -> None:
    decoy = _throwaway_decoy(definition)
    guard = ExitGuard(GuardLimits())
    for endpoint in definition.endpoints:
        method, path = sorted(endpoint.methods)[0], _sample_path(endpoint.path)
        started = time.perf_counter()
        try:
            response = decoy.handle(DecoyRequest(method, path, "preview"))
        except Exception as error:  # noqa: BLE001  (anything the generator raises is a definition problem)
            report.errors.append(Issue("render", f"{endpoint.path}: could not be generated ({type(error).__name__}: {error})"))
            continue
        elapsed = (time.perf_counter() - started) * 1000
        blocked = guard.inspect(response.media_type or "", response.body)
        report.samples.append({"path": endpoint.path, "method": method, "sample": path, "status": response.status,
                               "bytes": len(response.body), "ms": round(elapsed, 1), "exit_guard": blocked})
        if blocked:
            report.warnings.append(Issue("exit-guard", f"{endpoint.path}: Exit Guard would block this response ({blocked}); "
                                         "clients would get 'Response blocked' instead. Lower a list count or use fewer distinct emails."))
        if elapsed > SLOW_RENDER_MS:
            report.warnings.append(Issue("render", f"{endpoint.path}: took {elapsed:.0f} ms to generate"))
        if response.status == 404 and endpoint.status != 404 and _PARAM.search(endpoint.path):
            report.warnings.append(Issue("render", f"{endpoint.path}: a request for id 1 gets a 404 (no row with id 1 in the table)"))


def check(text: str) -> Report:
    """Everything that can be said about ``text`` without saving it."""
    report = Report()
    document, node, issues = load(text)
    if issues:
        report.errors = issues
        return report
    try:
        definition = parse_definition(document)
    except DefinitionError as error:
        position = locate(node, str(error)) if node is not None else None
        report.errors.append(Issue("schema", str(error), *(position or (None, None))))
        return report
    report.summary = _summary(definition)
    _dry_run(definition, report)
    return report


def to_document(text: str) -> tuple[dict | None, list[Issue]]:
    """The definition as plain data for the form, plus whatever the schema objects to (the form can help fix it).

    ``None`` means the text cannot be shown as a form at all: it is not valid YAML, breaks a safety rule, or is not a mapping.
    """
    document, node, issues = load(text)
    if issues:
        return None, issues
    if not isinstance(document, dict):
        return None, [Issue("schema", "a definition must be a mapping", 1, 1)]
    try:
        parse_definition(document)
    except DefinitionError as error:
        position = locate(node, str(error)) if node is not None else None
        issues = [Issue("schema", str(error), *(position or (None, None)))]
    return document, issues


class _Dumper(yaml.SafeDumper):
    """The style of the shipped definition: lists indented under their key, and short number lists on one line."""

    def increase_indent(self, flow=False, indentless=False):  # noqa: ANN001 - PyYAML's signature
        return super().increase_indent(flow, False)


def _represent_list(dumper: yaml.SafeDumper, items: list) -> yaml.Node:
    numbers = 0 < len(items) <= 4 and all(isinstance(i, (int, float)) and not isinstance(i, bool) for i in items)
    return dumper.represent_sequence("tag:yaml.org,2002:seq", items, flow_style=True if numbers else None)


_Dumper.add_representer(list, _represent_list)


def to_text(document: object) -> str:
    """YAML for a definition the form built. Raises ``ValueError`` if it cannot be written back faithfully."""
    if not isinstance(document, dict):
        raise ValueError("a definition must be a mapping")
    try:
        text = yaml.dump(document, Dumper=_Dumper, sort_keys=False, allow_unicode=True, default_flow_style=False, width=100)
    except (yaml.YAMLError, RecursionError) as error:
        raise ValueError(f"cannot be written as YAML: {error}") from error
    reread, _, issues = load(text)
    if issues or reread != document:
        raise ValueError("the form's content does not survive being written as YAML" + (f": {issues[0].message}" if issues else ""))
    return text


def preview(text: str, method: str, path: str) -> dict:
    """What the decoy would answer to ``method path``, using ``text`` (not necessarily saved)."""
    report = Report()
    document, node, issues = load(text)
    definition = None
    if not issues:
        try:
            definition = parse_definition(document)
        except DefinitionError as error:
            position = locate(node, str(error))
            issues = [Issue("schema", str(error), *(position or (None, None)))]
    if definition is None:
        report.errors = issues
        raise PreviewError(report)
    response = _throwaway_decoy(definition).handle(DecoyRequest(method.upper(), path, "preview"))
    body = response.body[:PREVIEW_BYTES].decode("utf-8", errors="replace")
    return {"status": response.status, "media_type": response.media_type, "headers": response.headers, "body": body,
            "bytes": len(response.body), "truncated": len(response.body) > PREVIEW_BYTES}
