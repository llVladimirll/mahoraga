import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  blankEndpoint, collapseUnchanged, endpointLabel, fieldKindOptions, parseConstValue, samplePath, buildDocument, buildEndpoint, buildField, buildResponse, countChanges, diffLines, lineSpan, positionOf,
  readDocument, readEndpoint, readField, readResponse, sortIssues,
} from '../src/decoyLogic.js';

const KINDS = ['int', 'float', 'word', 'name', 'email', 'bool', 'sentence', 'choice', 'const', 'product_name'];

// --- positions ---------------------------------------------------------------------------

test('a line and column become an offset in the text', () => {
  const text = 'ab\ncde\n\nf';
  assert.equal(positionOf(text, 1, 1), 0);
  assert.equal(positionOf(text, 2, 1), 3);
  assert.equal(positionOf(text, 2, 3), 5);
  assert.equal(positionOf(text, 3, 1), 7);
  assert.equal(positionOf(text, 4, 1), 8);
});

test('positions never leave the document or the line', () => {
  const text = 'ab\ncde';
  assert.equal(positionOf(text, 1, 99), 2, 'a column past the end stays on its line');
  assert.equal(positionOf(text, 99, 1), text.length, 'a line past the end is the end');
  for (const bad of [0, -3, null, undefined, 1.5, NaN]) assert.equal(positionOf(text, bad, 1), 0);
  assert.equal(positionOf('', 5, 5), 0);
});

test('the underlined span is the whole line', () => {
  assert.deepEqual(lineSpan('ab\ncde\nf', 2), { from: 3, to: 6 });
  assert.deepEqual(lineSpan('ab\ncde\nf', 3), { from: 7, to: 8 });
  assert.deepEqual(lineSpan('ab', 9), { from: 2, to: 2 });
});

test('issues are ordered by line, and the ones about no line come last', () => {
  const sorted = sortIssues([{ line: null }, { line: 9, column: 1 }, { line: 2, column: 7 }, { line: 2, column: 1 }]);
  assert.deepEqual(sorted.map((i) => [i.line, i.column]), [[2, 1], [2, 7], [9, 1], [null, undefined]]);
});

// --- the diff ----------------------------------------------------------------------------------

test('identical texts have no changes', () => {
  const { changed, ops } = diffLines('a\nb\n', 'a\nb\n');
  assert.equal(changed, false);
  assert.deepEqual(ops.map((o) => o.type), ['same', 'same']);
});

test('added, removed and changed lines are found, with their line numbers in both texts', () => {
  const { ops } = diffLines('one\ntwo\nthree\nfour\n', 'one\n2\nthree\nfour\nfive\n');
  assert.deepEqual(ops.map((o) => `${o.type}:${o.text}`), ['same:one', 'del:two', 'add:2', 'same:three', 'same:four', 'add:five']);
  assert.deepEqual(ops.map((o) => [o.oldLine, o.newLine]), [[1, 1], [2, null], [null, 2], [3, 3], [4, 4], [null, 5]]);
  assert.deepEqual(countChanges(ops), { added: 2, removed: 1 });
});

test('the diff never invents or loses a line: replaying it rebuilds both texts', () => {
  const cases = [['', 'a\nb\n'], ['a\nb\n', ''], ['a\nb\nc\nd\ne\n', 'b\nx\nd\ne\nf\n'], ['x\nx\nx\n', 'x\nx\n'], ['a\n\nb\n', 'a\nb\n']];
  for (const [before, after] of cases) {
    const { ops } = diffLines(before, after);
    assert.equal(ops.filter((o) => o.type !== 'add').map((o) => o.text).join('\n'), before.split('\n').filter((_, i, all) => !(i === all.length - 1 && all[i] === '')).join('\n'));
    assert.equal(ops.filter((o) => o.type !== 'del').map((o) => o.text).join('\n'), after.split('\n').filter((_, i, all) => !(i === all.length - 1 && all[i] === '')).join('\n'));
  }
});

test('a diff too big for the line-by-line method falls back to one removed and one added block', () => {
  const before = Array.from({ length: 300 }, (_, i) => `old ${i}`).join('\n');
  const after = Array.from({ length: 300 }, (_, i) => `new ${i}`).join('\n');
  const result = diffLines(before, after, { maxCells: 1000 });
  assert.equal(result.coarse, true);
  assert.deepEqual(countChanges(result.ops), { added: 300, removed: 300 });
  assert.equal(diffLines(before, after).coarse, false);
});

test('a one-line change in a big file is still cheap and exact', () => {
  const lines = Array.from({ length: 6000 }, (_, i) => `line ${i}`);
  const changed = [...lines];
  changed[3000] = 'CHANGED';
  const started = performance.now();
  const { ops, coarse } = diffLines(lines.join('\n'), changed.join('\n'));
  assert.ok(performance.now() - started < 500 && !coarse);
  assert.deepEqual(countChanges(ops), { added: 1, removed: 1 });
});

// --- reading and building fields -----------------------------------------------------------------

test('plain fields are editable; fields needing arguments are kept exactly as they were', () => {
  assert.equal(readField('a', 'int', KINDS).locked, false);
  assert.equal(readField('a', { type: 'float', range: [1, 9] }, KINDS).range[1], 9);
  assert.equal(readField('a', { type: 'const', value: 'x' }, KINDS).value, 'x');
  assert.equal(readField('a', 5, KINDS).kind, 'const');
  assert.equal(readField('a', { type: 'honeytoken' }, KINDS).kind, 'honeytoken');
  for (const raw of ['choice', 'sequence', 'nonsense', { type: 'choice' }, { type: 'sequence' }, { type: 'choice', values: [1] }, { type: 'name', locale: 'de_DE' }, { type: 'list', item: 'int' }, { a: 1 }, ['x'], null, { type: 'int', range: [1] }]) {
    assert.equal(readField('a', raw, KINDS).locked, true, JSON.stringify(raw));
  }
});

test('a field builds back to the form it came from, and a locked one is returned untouched', () => {
  for (const raw of ['int', { type: 'float', range: [1, 99] }, { type: 'const', value: 'ok' }, { type: 'honeytoken' }, { type: 'name', locale: 'de_DE' }, ['a', 'b']]) {
    assert.deepEqual(buildField(readField('f', raw, KINDS)), raw);
  }
  assert.equal(buildField(readField('f', 7, KINDS)).value, 7);
});

test('editing a field changes only that field', () => {
  const field = readField('n', 'int', KINDS);
  field.range = [3, 4];
  assert.deepEqual(buildField(field), { type: 'int', range: [3, 4] });
  field.kind = 'word';
  assert.equal(buildField(field), 'word', 'a range means nothing for a word: it is dropped');
});

test('a locked field is a copy, so editing the form cannot change what it was read from', () => {
  const raw = { type: 'choice', values: [1, 2] };
  const field = readField('f', raw, KINDS);
  field.raw.values.push(3);
  assert.deepEqual(raw.values, [1, 2]);
});

// --- responses --------------------------------------------------------------------------------------

test('an object, a list of objects and a fixed page are understood', () => {
  assert.equal(readResponse({ type: 'object', fields: { id: 'int' } }, KINDS).kind, 'object');
  assert.equal(readResponse({ id: 'int', name: 'name' }, KINDS).kind, 'object', 'an implicit object');
  const list = readResponse({ type: 'list', count: [2, 5], item: { id: 'int' } }, KINDS);
  assert.deepEqual([list.kind, list.low, list.high], ['list', 2, 5]);
  assert.deepEqual([readResponse({ type: 'list', count: 4, item: { id: 'int' } }, KINDS).low, readResponse({ type: 'list', count: 4, item: { id: 'int' } }, KINDS).high], [4, 4]);
  assert.equal(readResponse({ type: 'html', body: '<p>x</p>' }, KINDS).kind, 'static');
});

test('everything else is custom and stays exactly as written', () => {
  for (const raw of [{ type: 'collection', name: 'users' }, { type: 'row', collection: 'u', by: 'id' }, { type: 'list', count: 2, item: 'int' },
    { type: 'list', count: 'many', item: { id: 'int' } }, { type: 'object', fields: { a: 'int' }, extra: 1 }, 'int', 5, null, { type: 'html', body: 3 }]) {
    const shape = readResponse(raw, KINDS);
    assert.equal(shape.kind, 'custom', JSON.stringify(raw));
    assert.deepEqual(buildResponse(shape), raw);
  }
});

test('a response nobody touched is written back exactly as it was, even if it was in its short form', () => {
  const raw = { id: 'int', title: 'sentence' };
  assert.deepEqual(buildResponse(readResponse(raw, KINDS)), raw);
  const list = { type: 'list', count: [1, 3], item: { id: 'int' } };
  assert.deepEqual(buildResponse(readResponse(list, KINDS)), list);
});

test('a touched response is rebuilt in the explicit form', () => {
  const shape = readResponse({ id: 'int' }, KINDS);
  shape.fields.push({ name: 'mail', raw: null, locked: false, kind: 'email', range: null, value: null });
  shape.touched = true;
  assert.deepEqual(buildResponse(shape), { type: 'object', fields: { id: 'int', mail: 'email' } });
  const list = readResponse({ type: 'list', count: 3, item: { id: 'int' } }, KINDS);
  list.touched = true; list.low = 2; list.high = 2;
  assert.deepEqual(buildResponse(list).count, 2);
  list.high = 6;
  assert.deepEqual(buildResponse(list).count, [2, 6]);
});

test('keys of a fixed page the form does not show (armed_body) survive an edit', () => {
  const shape = readResponse({ type: 'text', body: 'a', armed_body: 'b' }, KINDS);
  shape.touched = true; shape.body = 'changed';
  assert.deepEqual(buildResponse(shape), { type: 'text', body: 'changed', armed_body: 'b' });
});

// --- endpoints and the document ----------------------------------------------------------------------

test('an endpoint keeps the keys the form does not edit', () => {
  const raw = { path: '/a', method: 'POST', status: 201, headers: { X: '1' }, response: { id: 'int' } };
  const endpoint = readEndpoint(raw, KINDS);
  assert.deepEqual([endpoint.methods, endpoint.status], [['POST'], 201]);
  assert.deepEqual(buildEndpoint(endpoint), raw);
});

test('defaults are left out and several methods are written as a list', () => {
  const endpoint = readEndpoint({ path: '/a', response: { id: 'int' } }, KINDS);
  assert.deepEqual(buildEndpoint(endpoint), { path: '/a', response: { id: 'int' } });
  endpoint.methods = ['GET', 'POST'];
  endpoint.status = '404';
  assert.deepEqual(buildEndpoint(endpoint), { path: '/a', method: ['GET', 'POST'], status: 404, response: { id: 'int' } });
});

const SAMPLE = {
  app: 'demo', fallback: 404, headers: { 'X-A': 'b' }, honeytokens: { track: true }, traps: ['/t-{hex}'], armed_traps: ['/z-{hex}'],
  collections: { users: { count: 3, fields: { id: { type: 'sequence' } } } }, not_found: { type: 'text', body: 'nope' },
  endpoints: [{ path: '/a', response: { id: 'int' } }, { path: '/u/{id}', response: { type: 'row', collection: 'users', by: 'id' } }],
};

test('a document that was not edited is written back as the same data', () => {
  const document = buildDocument(readDocument(SAMPLE, KINDS));
  assert.deepEqual(document, SAMPLE, 'including fallback: 404 staying a number');
});

test('a fallback typed as text stays text, and a numeric one stays a number', () => {
  const form = readDocument({ app: 'a', fallback: 'mimic', endpoints: [] }, KINDS);
  assert.equal(buildDocument(form).fallback, 'mimic');
  form.fallback = '404';
  assert.strictEqual(buildDocument(form).fallback, 404);
});

test('what the form does not know about (shared tables, the 404 page, armed traps) is carried through', () => {
  const document = buildDocument(readDocument(SAMPLE, KINDS));
  assert.deepEqual(document.collections, SAMPLE.collections);
  assert.deepEqual(document.not_found, SAMPLE.not_found);
  assert.deepEqual(document.armed_traps, SAMPLE.armed_traps);
  assert.deepEqual(document.endpoints[1], SAMPLE.endpoints[1]);
});

test('edits to the simple parts show up, and empty lists leave their keys out', () => {
  const form = readDocument(SAMPLE, KINDS);
  form.app = 'renamed'; form.fallback = 'mimic'; form.headers = [{ name: ' ', value: 'x' }]; form.traps = ['  ', ''];
  form.track = false; form.armedTraps = [];
  const document = buildDocument(form);
  assert.equal(document.app, 'renamed'); assert.equal(document.fallback, 'mimic');
  assert.ok(!('headers' in document) && !('traps' in document) && !('armed_traps' in document));
  assert.deepEqual(document.honeytokens, { track: false });
});

test('honeytokens are only written when they say something', () => {
  const none = readDocument({ app: 'a', endpoints: [] }, KINDS);
  assert.ok(!('honeytokens' in buildDocument(none)));
  none.track = false;
  assert.deepEqual(buildDocument(none).honeytokens, { track: false });
  const extras = readDocument({ app: 'a', honeytokens: { track: true, ttl: 5 }, endpoints: [] }, KINDS);
  assert.deepEqual(buildDocument(extras).honeytokens, { track: true, ttl: 5 });
});

test('odd input does not crash the reader', () => {
  for (const document of [{}, { endpoints: 'no' }, { traps: 'no', headers: [1], honeytokens: 'x', app: 5 }, { endpoints: [{}, { path: 5 }, { path: '/a' }] }]) {
    const form = readDocument(document, KINDS);
    assert.doesNotThrow(() => buildDocument(form));
  }
});

test('a new endpoint starts as a small valid object response', () => {
  const endpoint = blankEndpoint();
  assert.deepEqual(buildEndpoint(endpoint), { path: '/api/', response: { type: 'object', fields: { id: 'int' } } });
});

// --- showing a diff ------------------------------------------------------------------------------------------

const same = (n) => Array.from({ length: n }, (_, i) => ({ type: 'same', text: `s${i}` }));

test('a diff shows changes with two lines of context and folds the rest', () => {
  const ops = [...same(10), { type: 'add', text: 'new' }, ...same(10)];
  const shown = collapseUnchanged(ops, 2);
  assert.deepEqual(shown.map((o) => o.type), ['gap', 'same', 'same', 'add', 'same', 'same', 'gap']);
  assert.deepEqual(shown.filter((o) => o.type === 'gap').map((o) => o.count), [8, 8]);
});

test('folding never hides a change or loses count of what it hides', () => {
  const ops = [...same(5), { type: 'del', text: 'a' }, ...same(7), { type: 'add', text: 'b' }, ...same(4)];
  const shown = collapseUnchanged(ops, 1);
  const total = shown.reduce((sum, o) => sum + (o.type === 'gap' ? o.count : 1), 0);
  assert.equal(total, ops.length);
  assert.equal(shown.filter((o) => o.type === 'add' || o.type === 'del').length, 2);
});

test('changes close together are one block with no gap between', () => {
  const shown = collapseUnchanged([...same(2), { type: 'add', text: 'x' }, ...same(2), { type: 'del', text: 'y' }, ...same(2)], 2);
  assert.ok(!shown.some((o) => o.type === 'gap'));
});

test('with nothing changed there is nothing to show', () => {
  assert.deepEqual(collapseUnchanged(same(30)), []);
  assert.deepEqual(collapseUnchanged([]), []);
});

// --- typed values ------------------------------------------------------------------------------------------------

test('a typed constant keeps the kind of value it had while the text still fits', () => {
  assert.equal(parseConstValue('42', 7), 42);
  assert.equal(parseConstValue('4.5', 7), 4.5);
  assert.equal(parseConstValue('abc', 7), 'abc', 'text that is no longer a number becomes text');
  assert.equal(parseConstValue('', 7), '');
  assert.equal(parseConstValue('true', false), true);
  assert.equal(parseConstValue('maybe', false), 'maybe');
  assert.equal(parseConstValue('42', 'text'), '42', 'a string stays a string, however it looks');
  assert.equal(parseConstValue('1e999', 3), '1e999', 'a number that overflows is not a number');
});

test('placeholders in a path become something the preview can ask for', () => {
  assert.equal(samplePath('/api/items/{id}'), '/api/items/1');
  assert.equal(samplePath('/a/{x}/b/{y}'), '/a/1/b/1');
  assert.equal(samplePath(''), '/');
  assert.equal(samplePath(undefined), '/');
});

test('the type menu offers what the form can build and nothing that needs extra arguments', () => {
  const options = fieldKindOptions(KINDS);
  assert.ok(options.includes('email') && options.includes('const') && options.includes('honeytoken'));
  assert.ok(!options.includes('choice') && !options.includes('sequence'));
  assert.equal(new Set(options).size, options.length);
  for (const option of options.filter((o) => !['const', 'honeytoken'].includes(o))) assert.equal(readField('f', option, KINDS).locked, false, option);
});

test('endpoints are labelled by method, path and any unusual status', () => {
  assert.equal(endpointLabel({ methods: ['GET'], path: '/a', status: 200 }), 'GET /a');
  assert.equal(endpointLabel({ methods: ['GET', 'POST'], path: '/a', status: '404' }), 'GET/POST /a (404)');
  assert.equal(endpointLabel({ methods: ['GET'], path: '', status: 200 }), 'GET (no path)');
});
