// The form view of a decoy definition. It edits the common parts; anything it does not understand (shared tables,
// rows, collections, a field with arguments) is shown as read-only and written back exactly as it was.
// The model comes from decoyLogic.readDocument and is changed in place; `onChange` says "build the YAML again".

import { add, clear, fill, h } from '../dom.js';
import { RANGE_KINDS, blankEndpoint, blankField, endpointLabel, fieldKindOptions, parseConstValue } from '../decoyLogic.js';

let counter = 0;
const nextId = (prefix) => `${prefix}-${(counter += 1)}`;

function labelled(text, control, hint) {
  control.id = nextId('f');
  return h('div', { class: 'field' }, h('label', { for: control.id }, text), control, hint ? h('span', { class: 'note' }, hint) : null);
}

const textInput = (value, onInput, attrs = {}) => h('input', { type: 'text', value, autocomplete: 'off', spellcheck: 'false', oninput: (e) => onInput(e.target.value), ...attrs });
const numberInput = (value, onInput, attrs = {}) => h('input', { type: 'number', value, oninput: (e) => onInput(e.target.value === '' ? null : Number(e.target.value)), ...attrs });
const select = (options, value, onChange, attrs = {}) => h('select', { onchange: (e) => onChange(e.target.value), ...attrs },
  options.map((option) => h('option', { value: option, selected: option === value }, option)));

/** A list of one-line strings (traps) with add and remove. */
function stringList(items, { label, hint, addText, placeholder }, onChange) {
  const box = h('div', { class: 'list-editor' });
  function draw() {
    fill(box, 
      h('h4', {}, label), hint ? h('p', { class: 'note' }, hint) : null,
      items.length ? null : h('p', { class: 'empty' }, 'None.'),
      items.map((value, index) => h('div', { class: 'row-inline' },
        textInput(value, (next) => { items[index] = next; onChange(); }, { placeholder, 'aria-label': `${label} ${index + 1}` }),
        h('button', { class: 'btn', type: 'button', onclick: () => { items.splice(index, 1); draw(); onChange(); }, 'aria-label': `Remove ${label.toLowerCase()} ${index + 1}` }, 'Remove'))),
      h('button', { class: 'btn', type: 'button', onclick: () => { items.push(''); draw(); onChange(); } }, addText));
  }
  draw();
  return box;
}

function headersEditor(headers, onChange) {
  const box = h('div', { class: 'list-editor' });
  function draw() {
    fill(box, 
      h('h4', {}, 'Response headers'), h('p', { class: 'note' }, 'Sent with every decoy answer, so it looks like the real server (for example its framework header).'),
      headers.length ? null : h('p', { class: 'empty' }, 'None.'),
      headers.map((header, index) => h('div', { class: 'row-inline' },
        textInput(header.name, (next) => { header.name = next; onChange(); }, { placeholder: 'Header name', 'aria-label': `Header name ${index + 1}` }),
        textInput(header.value, (next) => { header.value = next; onChange(); }, { placeholder: 'Value', 'aria-label': `Header value ${index + 1}` }),
        h('button', { class: 'btn', type: 'button', onclick: () => { headers.splice(index, 1); draw(); onChange(); }, 'aria-label': `Remove header ${index + 1}` }, 'Remove'))),
      h('button', { class: 'btn', type: 'button', onclick: () => { headers.push({ name: '', value: '' }); draw(); onChange(); } }, 'Add a header'));
  }
  draw();
  return box;
}

function fieldsTable(shape, schema, touch) {
  const kinds = fieldKindOptions(schema.kinds);
  const box = h('div', { class: 'table-scroll' });
  function draw() {
    fill(box, h('table', { class: 'data-table fields-table' },
      h('caption', { class: 'visually-hidden' }, 'Fields of the response'),
      h('thead', {}, h('tr', {}, ['Field', 'Fake value', 'Detail', ''].map((t) => h('th', { scope: 'col' }, t)))),
      h('tbody', {}, shape.fields.map((field, index) => fieldRow(field, index)))),
    h('button', { class: 'btn', type: 'button', onclick: () => { shape.fields.push(blankField(schema.kinds)); touch(); draw(); } }, 'Add a field'));
  }
  function fieldRow(field, index) {
    const remove = h('button', { class: 'btn', type: 'button', 'aria-label': `Remove field ${field.name || index + 1}`, onclick: () => { shape.fields.splice(index, 1); touch(); draw(); } }, 'Remove');
    if (field.locked) {
      return h('tr', {}, h('th', { scope: 'row' }, field.name), h('td', { colspan: 2 }, h('code', {}, JSON.stringify(field.raw)), h('span', { class: 'note' }, ' Edited in the YAML tab; kept as written.')), h('td', {}, remove));
    }
    const detail = h('td', {});
    function drawDetail() {
      if (RANGE_KINDS.includes(field.kind)) {
        field.range = field.range || (field.kind === 'int' ? [1, 100] : [1, 100]);
        fill(detail, 
          h('label', { class: 'inline' }, 'from ', numberInput(field.range[0], (n) => { field.range[0] = n ?? 0; touch(); }, { 'aria-label': `${field.name || 'field'} minimum`, step: 'any' })),
          h('label', { class: 'inline' }, ' to ', numberInput(field.range[1], (n) => { field.range[1] = n ?? 0; touch(); }, { 'aria-label': `${field.name || 'field'} maximum`, step: 'any' })));
      } else if (field.kind === 'const') {
        if (field.value === null || field.value === undefined) field.value = '';
        fill(detail, h('label', { class: 'inline' }, 'always ', textInput(String(field.value), (text) => { field.value = parseConstValue(text, field.value); touch(); }, { 'aria-label': `${field.name || 'field'} fixed value` })));
      } else if (field.kind === 'honeytoken') {
        fill(detail, h('span', { class: 'note' }, 'A tracked fake token; using it elsewhere is logged as theft.'));
      } else {
        field.range = null;
        clear(detail);
      }
    }
    drawDetail();
    return h('tr', {},
      h('th', { scope: 'row' }, textInput(field.name, (next) => { field.name = next; touch(); }, { placeholder: 'name', 'aria-label': `Field ${index + 1} name` })),
      h('td', {}, select(kinds, field.kind, (next) => { field.kind = next; drawDetail(); touch(); }, { 'aria-label': `${field.name || `Field ${index + 1}`} type` })),
      detail, h('td', {}, remove));
  }
  draw();
  return box;
}

function responseEditor(shape, schema, onChange) {
  const touch = () => { shape.touched = true; onChange(); };
  if (shape.kind === 'custom') {
    return h('div', { class: 'locked' }, h('p', { class: 'note' }, 'This response uses features the form does not edit (shared tables, rows, or a shape of its own). It is kept as written; change it in the YAML tab.'),
      h('pre', { class: 'code-block' }, h('code', {}, JSON.stringify(shape.raw, null, 2))));
  }
  if (shape.kind === 'static') {
    return h('div', { class: 'stack-tight' },
      labelled('Page type', select(schema.static_types, shape.type, (next) => { shape.type = next; touch(); })),
      labelled('Body', h('textarea', { rows: 6, spellcheck: 'false', oninput: (e) => { shape.body = e.target.value; touch(); } }, shape.body)),
      Object.keys(shape.extra).length ? h('p', { class: 'note' }, `Also kept as written: ${Object.keys(shape.extra).join(', ')}.`) : null);
  }
  const listCount = shape.kind === 'list' ? h('div', { class: 'row-inline' },
    h('label', { class: 'inline' }, 'Rows from ', numberInput(shape.low, (n) => { shape.low = n ?? 0; touch(); }, { min: 0, max: schema.max_list_items, 'aria-label': 'Fewest rows' })),
    h('label', { class: 'inline' }, ' to ', numberInput(shape.high, (n) => { shape.high = n ?? 0; touch(); }, { min: 0, max: schema.max_list_items, 'aria-label': 'Most rows' })),
    h('span', { class: 'note' }, `at most ${schema.max_list_items}`)) : null;
  return h('div', { class: 'stack-tight' }, h('p', { class: 'note' }, shape.kind === 'list' ? 'A list of rows, each with these fields.' : 'One object with these fields.'), listCount, fieldsTable(shape, schema, touch));
}

function endpointEditor(endpoint, schema, onChange, remove, open) {
  const summary = h('span', {}, endpointLabel(endpoint));
  const touch = () => { summary.textContent = endpointLabel(endpoint); onChange(); };
  const methods = h('fieldset', { class: 'methods' }, h('legend', {}, 'Methods'), schema.methods.map((method) => {
    const id = nextId('m');
    return h('span', { class: 'check' }, h('input', { id, type: 'checkbox', checked: endpoint.methods.includes(method), onchange: (e) => {
      const next = e.target.checked ? [...endpoint.methods, method] : endpoint.methods.filter((m) => m !== method);
      if (!next.length) { e.target.checked = true; return; } // an endpoint answers at least one method
      endpoint.methods = schema.methods.filter((m) => next.includes(m));
      touch();
    } }), h('label', { for: id }, method));
  }));
  return h('details', { class: 'endpoint', open },
    h('summary', {}, summary),
    h('div', { class: 'endpoint-body' },
      labelled('Path', textInput(endpoint.path, (next) => { endpoint.path = next; touch(); }, { placeholder: '/api/items/{id}' }), 'Use {name} for a part that changes.'),
      methods,
      labelled('Status', numberInput(endpoint.status, (n) => { endpoint.status = n ?? 200; touch(); }, { min: 100, max: 599 })),
      h('h4', {}, 'Response'), responseEditor(endpoint.response, schema, onChange),
      h('button', { class: 'btn', type: 'button', onclick: remove }, 'Remove this endpoint')));
}

/** The whole form for `model` (from readDocument). `schema` is what /api/decoy/schema returned. */
export function renderForm(model, schema, onChange) {
  const root = h('div', { class: 'form-view' });
  const endpoints = h('div', { class: 'stack-tight' });

  function drawEndpoints(openLast = false) {
    fill(endpoints, 
      model.endpoints.length ? null : h('p', { class: 'empty' }, 'No endpoints: every request gets the fallback answer.'),
      model.endpoints.map((endpoint, index) => endpointEditor(endpoint, schema, onChange, () => { model.endpoints.splice(index, 1); drawEndpoints(); onChange(); }, openLast && index === model.endpoints.length - 1)),
      h('button', { class: 'btn', type: 'button', onclick: () => { model.endpoints.push(blankEndpoint()); drawEndpoints(true); onChange(); } }, 'Add an endpoint'));
  }
  drawEndpoints();

  const kept = [...(Object.keys(model.rest)), ...(model.endpoints.some((e) => e.response.kind === 'custom') ? ['some responses'] : [])];
  add(root, 
    kept.length ? h('p', { class: 'banner' }, `The form keeps these exactly as they are, because only the YAML tab edits them: ${kept.join(', ')}.`) : null,
    h('p', { class: 'note' }, 'Saving from the form rewrites the YAML, so comments in it are lost.'),
    h('section', { class: 'form-section' }, h('h3', {}, 'The app'),
      labelled('Name', textInput(model.app, (next) => { model.app = next; onChange(); }), 'Shown in logs; not sent to anyone.'),
      labelled('Answer for unknown paths', select(schema.fallbacks, model.fallback, (next) => { model.fallback = next; onChange(); }), 'mimic: a believable generic answer. 404: look like the real app does.'),
      h('div', { class: 'check' }, h('input', { id: 'track-honeytokens', type: 'checkbox', checked: model.track, onchange: (e) => { model.track = e.target.checked; onChange(); } }),
        h('label', { for: 'track-honeytokens' }, 'Track honeytokens (a fake token used elsewhere is logged as confirmed theft)')),
      headersEditor(model.headers, onChange)),
    h('section', { class: 'form-section' }, h('h3', {}, 'Traps'),
      stringList(model.traps, { label: 'Trap paths', hint: 'Paths no real app has. {hex} becomes a random string, different for every install, so nobody can guess it.', addText: 'Add a trap', placeholder: '/admin/export-{hex}' }, onChange),
      stringList(model.armedTraps, { label: 'Extra traps (only at the highest awareness level)', hint: 'Live only while the Gate is at Critical.', addText: 'Add an extra trap', placeholder: '/backup-{hex}.tar.gz' }, onChange)),
    h('section', { class: 'form-section' }, h('h3', {}, 'Endpoints'), endpoints));
  return root;
}
