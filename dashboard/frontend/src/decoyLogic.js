// Pure logic for the decoy editor: no DOM, so it is tested with `node --test`.

// --- positions ---------------------------------------------------------------------------------

/** The character offset of a 1-based line and column in `text` (clamped to the document). */
export function positionOf(text, line, column = 1) {
  if (!Number.isInteger(line) || line < 1) return 0;
  let offset = 0;
  for (let current = 1; current < line; current += 1) {
    const next = text.indexOf('\n', offset);
    if (next === -1) return text.length;
    offset = next + 1;
  }
  const end = text.indexOf('\n', offset);
  const lineEnd = end === -1 ? text.length : end;
  return Math.min(offset + Math.max(0, (column || 1) - 1), lineEnd);
}

/** From the start of the line to its end: what an error on that line underlines. */
export function lineSpan(text, line) {
  const from = positionOf(text, line, 1);
  const end = text.indexOf('\n', from);
  return { from, to: end === -1 ? text.length : end };
}

/** Issues sorted the way a reader wants them: by line, then the ones with no line at the end. */
export function sortIssues(issues) {
  return [...issues].sort((a, b) => (a.line ?? Infinity) - (b.line ?? Infinity) || (a.column ?? 0) - (b.column ?? 0));
}

// --- a line diff ------------------------------------------------------------------------------

const splitLines = (text) => {
  const lines = text.split('\n');
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines;
};

/**
 * Lines that differ between two texts, in order: `{type: 'same'|'add'|'del', text, oldLine, newLine}`.
 * Common first and last lines are trimmed away, then a longest-common-subsequence runs on the middle.
 * When the middle is too big for that (a definition is capped at ~256 KB), it is shown as one removed
 * block and one added block, and `coarse` says so.
 */
export function diffLines(oldText, newText, { maxCells = 2_000_000 } = {}) {
  const a = splitLines(oldText);
  const b = splitLines(newText);
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start += 1;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) { endA -= 1; endB -= 1; }
  const midA = a.slice(start, endA);
  const midB = b.slice(start, endB);

  const ops = [];
  for (let i = 0; i < start; i += 1) ops.push({ type: 'same', text: a[i] });
  let coarse = false;
  if (midA.length * midB.length > maxCells) {
    coarse = true;
    midA.forEach((text) => ops.push({ type: 'del', text }));
    midB.forEach((text) => ops.push({ type: 'add', text }));
  } else {
    ops.push(...lcsOps(midA, midB));
  }
  for (let i = endA; i < a.length; i += 1) ops.push({ type: 'same', text: a[i] });

  let oldLine = 0;
  let newLine = 0;
  for (const op of ops) {
    if (op.type !== 'add') oldLine += 1;
    if (op.type !== 'del') newLine += 1;
    op.oldLine = op.type === 'add' ? null : oldLine;
    op.newLine = op.type === 'del' ? null : newLine;
  }
  return { ops, coarse, changed: ops.some((op) => op.type !== 'same') };
}

function lcsOps(a, b) {
  const n = a.length;
  const m = b.length;
  const width = m + 1;
  const table = new Uint32Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      table[i * width + j] = a[i] === b[j] ? table[(i + 1) * width + j + 1] + 1 : Math.max(table[(i + 1) * width + j], table[i * width + j + 1]);
    }
  }
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { ops.push({ type: 'same', text: a[i] }); i += 1; j += 1; }
    else if (table[(i + 1) * width + j] >= table[i * width + j + 1]) { ops.push({ type: 'del', text: a[i] }); i += 1; }
    else { ops.push({ type: 'add', text: b[j] }); j += 1; }
  }
  while (i < n) { ops.push({ type: 'del', text: a[i] }); i += 1; }
  while (j < m) { ops.push({ type: 'add', text: b[j] }); j += 1; }
  return ops;
}

export const countChanges = (ops) => ({ added: ops.filter((o) => o.type === 'add').length, removed: ops.filter((o) => o.type === 'del').length });

// --- the form's model of a definition ------------------------------------------------------------

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const subsetOf = (object, allowed) => Object.keys(object).every((key) => allowed.includes(key));
const clone = (value) => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));

export const NEEDS_ARGUMENTS = ['choice', 'const', 'sequence'];
export const RANGE_KINDS = ['int', 'float'];

/** What the field editor can show for one field spec; anything else is `locked` and kept exactly as it was. */
export function readField(name, raw, kinds) {
  const locked = { name, raw: clone(raw), locked: true, kind: null, range: null, value: null };
  if (typeof raw === 'string') {
    return kinds.includes(raw) && !NEEDS_ARGUMENTS.includes(raw) ? { name, raw, locked: false, kind: raw, range: null, value: null } : locked;
  }
  if (typeof raw === 'number' || typeof raw === 'boolean') return { name, raw, locked: false, kind: 'const', range: null, value: raw };
  if (!isObject(raw) || typeof raw.type !== 'string') return locked;
  if (raw.type === 'const') {
    return subsetOf(raw, ['type', 'value']) && ['string', 'number', 'boolean'].includes(typeof raw.value)
      ? { name, raw, locked: false, kind: 'const', range: null, value: raw.value } : locked;
  }
  if (raw.type === 'honeytoken') return subsetOf(raw, ['type']) ? { name, raw, locked: false, kind: 'honeytoken', range: null, value: null } : locked;
  if (!kinds.includes(raw.type) || NEEDS_ARGUMENTS.includes(raw.type)) return locked;
  if (subsetOf(raw, ['type'])) return { name, raw, locked: false, kind: raw.type, range: null, value: null };
  const rangeOk = RANGE_KINDS.includes(raw.type) && subsetOf(raw, ['type', 'range']) && Array.isArray(raw.range)
    && raw.range.length === 2 && raw.range.every((n) => typeof n === 'number');
  return rangeOk ? { name, raw, locked: false, kind: raw.type, range: [...raw.range], value: null } : locked;
}

export function buildField(field) {
  if (field.locked) return clone(field.raw);
  if (field.kind === 'const') return { type: 'const', value: field.value };
  if (field.kind === 'honeytoken') return { type: 'honeytoken' };
  if (RANGE_KINDS.includes(field.kind) && field.range) return { type: field.kind, range: [...field.range] };
  return field.kind;
}

function readFields(mapping, kinds) {
  return Object.entries(mapping).map(([name, raw]) => readField(name, raw, kinds));
}

/** A response the form can edit (an object, a list of objects, or a fixed page), or `custom`, shown but not editable. */
export function readResponse(raw, kinds, staticTypes = ['html', 'text']) {
  const custom = { kind: 'custom', raw: clone(raw), touched: false };
  if (!isObject(raw)) return custom;
  const objectFields = (value) => {
    if (isObject(value) && (typeof value.type !== 'string' || (value.type === 'object' && subsetOf(value, ['type', 'fields']) && isObject(value.fields)))) {
      return readFields(typeof value.type === 'string' ? value.fields : value, kinds);
    }
    return null;
  };
  const fields = objectFields(raw);
  if (fields) return { kind: 'object', fields, original: clone(raw), touched: false };
  if (raw.type === 'list' && subsetOf(raw, ['type', 'count', 'item'])) {
    const itemFields = objectFields(raw.item);
    const count = raw.count ?? 1;
    const countOk = Number.isInteger(count) || (Array.isArray(count) && count.length === 2 && count.every(Number.isInteger));
    if (itemFields && countOk) {
      const [low, high] = Array.isArray(count) ? count : [count, count];
      return { kind: 'list', low, high, fields: itemFields, original: clone(raw), touched: false };
    }
    return custom;
  }
  if (staticTypes.includes(raw.type) && subsetOf(raw, ['type', 'body', 'armed_body']) && typeof raw.body === 'string') {
    const { type, body, ...extra } = raw;
    return { kind: 'static', type, body, extra, original: clone(raw), touched: false };
  }
  return custom;
}

export function buildResponse(shape) {
  if (shape.kind === 'custom') return clone(shape.raw);
  if (!shape.touched) return clone(shape.original); // what the form did not change is not rewritten
  if (shape.kind === 'static') return { type: shape.type, body: shape.body, ...shape.extra };
  const fields = Object.fromEntries(shape.fields.map((field) => [field.name, buildField(field)]));
  if (shape.kind === 'object') return { type: 'object', fields };
  return { type: 'list', count: shape.low === shape.high ? shape.low : [shape.low, shape.high], item: fields };
}

export function readEndpoint(raw, kinds, staticTypes) {
  const methods = raw.method === undefined ? ['GET'] : (Array.isArray(raw.method) ? raw.method : [raw.method]).map((m) => String(m).toUpperCase());
  return { raw: clone(raw), path: typeof raw.path === 'string' ? raw.path : '', methods, status: raw.status ?? 200, response: readResponse(raw.response, kinds, staticTypes) };
}

export function buildEndpoint(endpoint) {
  const { path: _p, method: _m, status: _s, response: _r, ...rest } = endpoint.raw;
  const built = { path: endpoint.path };
  if (!(endpoint.methods.length === 1 && endpoint.methods[0] === 'GET')) built.method = endpoint.methods.length === 1 ? endpoint.methods[0] : [...endpoint.methods];
  if (Number(endpoint.status) !== 200) built.status = Number(endpoint.status);
  return { ...built, ...rest, response: buildResponse(endpoint.response) };
}

/** The whole form: the parts it edits as fields, the endpoints as models, and everything else carried through. */
export function readDocument(document, kinds, staticTypes) {
  const known = ['app', 'fallback', 'headers', 'honeytokens', 'traps', 'armed_traps', 'endpoints'];
  const honeytokens = isObject(document.honeytokens) ? document.honeytokens : {};
  return {
    app: typeof document.app === 'string' ? document.app : '',
    fallback: document.fallback === undefined ? '404' : String(document.fallback),
    track: honeytokens.track !== false,
    honeytokenExtras: Object.fromEntries(Object.entries(honeytokens).filter(([key]) => key !== 'track')),
    hadHoneytokens: 'honeytokens' in document,
    headers: isObject(document.headers) ? Object.entries(document.headers).map(([name, value]) => ({ name, value: String(value) })) : [],
    traps: Array.isArray(document.traps) ? document.traps.map(String) : [],
    armedTraps: Array.isArray(document.armed_traps) ? document.armed_traps.map(String) : [],
    endpoints: (Array.isArray(document.endpoints) ? document.endpoints : []).map((raw) => readEndpoint(raw, kinds, staticTypes)),
    rest: Object.fromEntries(Object.entries(document).filter(([key]) => !known.includes(key))),
  };
}

export function buildDocument(form) {
  // `fallback: 404` is how people write it (and how the shipped file does); keep it a number rather than the string '404'.
  const document = { app: form.app, fallback: /^\d+$/.test(form.fallback) ? Number(form.fallback) : form.fallback };
  const headers = form.headers.filter((h) => h.name.trim());
  if (headers.length) document.headers = Object.fromEntries(headers.map((h) => [h.name.trim(), h.value]));
  if (!form.track || form.hadHoneytokens || Object.keys(form.honeytokenExtras).length) document.honeytokens = { track: form.track, ...form.honeytokenExtras };
  const traps = form.traps.map((t) => t.trim()).filter(Boolean);
  const armed = form.armedTraps.map((t) => t.trim()).filter(Boolean);
  if (traps.length) document.traps = traps;
  if (armed.length) document.armed_traps = armed;
  Object.assign(document, form.rest);
  document.endpoints = form.endpoints.map(buildEndpoint);
  return document;
}

export const blankField = (kinds) => ({ name: '', raw: null, locked: false, kind: kinds.includes('word') ? 'word' : kinds[0], range: null, value: null });
export const blankEndpoint = () => ({ raw: {}, path: '/api/', methods: ['GET'], status: 200,
  response: { kind: 'object', fields: [{ name: 'id', raw: null, locked: false, kind: 'int', range: null, value: null }], original: null, touched: true } });

// --- showing a diff -----------------------------------------------------------------------------------

/** Keep changed lines and `context` lines around them; a run of untouched lines becomes one `{type: 'gap', count}`. */
export function collapseUnchanged(ops, context = 2) {
  const keep = new Array(ops.length).fill(false);
  ops.forEach((op, index) => {
    if (op.type === 'same') return;
    for (let i = Math.max(0, index - context); i <= Math.min(ops.length - 1, index + context); i += 1) keep[i] = true;
  });
  const shown = [];
  let skipped = 0;
  ops.forEach((op, index) => {
    if (keep[index]) {
      if (skipped) shown.push({ type: 'gap', count: skipped });
      skipped = 0;
      shown.push(op);
    } else skipped += 1;
  });
  if (skipped && shown.length) shown.push({ type: 'gap', count: skipped });
  return shown;
}

// --- values typed into the form ---------------------------------------------------------------------------

/** What a typed constant means: it keeps the kind of value it had (a number stays a number) while the text still fits it. */
export function parseConstValue(text, previous) {
  if (typeof previous === 'number') {
    const number = Number(text);
    return text.trim() !== '' && Number.isFinite(number) ? number : text;
  }
  if (typeof previous === 'boolean') return text === 'true' ? true : text === 'false' ? false : text;
  return text;
}

/** A path to try in the preview: `{id}` and `{name}`-style placeholders become 1, which most fake tables have. */
export const samplePath = (path) => String(path || '/').replace(/\{[^}]*\}/g, '1');

/** Options for a field's type menu: everything the form can build without extra arguments, plus the two special ones. */
export function fieldKindOptions(kinds) {
  const plain = kinds.filter((kind) => !['choice', 'sequence', 'const', 'honeytoken'].includes(kind));
  return [...plain, 'const', 'honeytoken'];
}

/** A one-line label for an endpoint in a list: `GET /api/items (200)`. */
export const endpointLabel = (endpoint) => `${endpoint.methods.join('/')} ${endpoint.path || '(no path)'}${Number(endpoint.status) === 200 ? '' : ` (${endpoint.status})`}`;
