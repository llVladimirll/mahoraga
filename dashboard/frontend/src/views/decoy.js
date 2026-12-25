// The decoy page: edit the definition as YAML (with a live checker) or as a form, preview what the decoy would
// answer, see what changed against the live version, save, and roll back. The server is the only judge: nothing
// is saved unless /api/decoy/definition accepts it, and every check here is the same one the decoy itself runs.

import { ApiError, AuthError, api } from '../api.js';
import { add, clear, fill, h } from '../dom.js';
import { buildDocument, collapseUnchanged, countChanges, diffLines, readDocument, samplePath, sortIssues } from '../decoyLogic.js';
import { createEditor } from '../editor.js';
import { renderForm } from './decoyForm.js';

const CHECK_DELAY_MS = 450;
const BUILD_DELAY_MS = 300;
const MAX_DIFF_ROWS = 600;

// The unsaved text survives a trip to another page (not a reload): it is only a variable, never written to storage.
let draft = null;

const when = (iso) => (iso ? new Intl.DateTimeFormat(undefined, { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(iso)) : '–');
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function debounce(fn, delay) {
  let timer = null;
  const wrapped = (...args) => { clearTimeout(timer); timer = setTimeout(() => { timer = null; fn(...args); }, delay); };
  wrapped.flush = () => { if (timer !== null) { clearTimeout(timer); timer = null; return fn(); } return undefined; };
  wrapped.cancel = () => { clearTimeout(timer); timer = null; };
  wrapped.pending = () => timer !== null;
  return wrapped;
}

export function mountDecoy(root) {
  let stopped = false;
  let schema = null;
  let editor = null;
  const state = { info: null, baseText: '', text: '', mode: 'yaml', report: null, form: null, saving: false, busy: false, confirming: null, loaded: false };
  let checkSeq = 0;
  let buildSeq = 0;

  // --- the pieces of the page -------------------------------------------------------------------------
  const banner = h('p', { class: 'banner', role: 'status', hidden: true });
  const status = h('div', { class: 'status-row' });
  const editorHost = h('div', { class: 'editor-host' });
  const formHost = h('div', { class: 'form-host', hidden: true });
  const problems = h('div', { class: 'problems', 'aria-live': 'polite' });
  const noteInput = h('input', { type: 'text', maxlength: 200, placeholder: 'What changed? (optional)', 'aria-label': 'Note for this version', autocomplete: 'off' });
  const saveButton = h('button', { class: 'btn primary', type: 'button', onclick: () => save() }, 'Save and apply');
  const discardButton = h('button', { class: 'btn', type: 'button', onclick: () => discard() }, 'Discard changes');
  const yamlTab = h('button', { class: 'seg-btn', type: 'button', 'aria-pressed': 'true', onclick: () => showMode('yaml') }, 'YAML');
  const formTab = h('button', { class: 'seg-btn', type: 'button', 'aria-pressed': 'false', onclick: () => showMode('form') }, 'Form');
  const previewBody = h('div', { class: 'preview-out' });
  const methodSelect = h('select', { 'aria-label': 'Method to preview' });
  const pathInput = h('input', { type: 'text', value: '/', 'aria-label': 'Path to preview', autocomplete: 'off', spellcheck: 'false' });
  const pickSelect = h('select', { 'aria-label': 'Pick an endpoint of this definition', onchange: (e) => pick(e.target.value) });
  const diffBody = h('div', { class: 'diff' });
  const versionsBody = h('div', {});

  const say = (text, { keep = false } = {}) => { banner.textContent = text; banner.hidden = !text; if (!keep && text) banner.scrollIntoView({ block: 'nearest' }); };
  const dirty = () => state.loaded && state.text !== state.baseText;

  function authOr(error, fallback) {
    if (error instanceof AuthError) return; // the shell shows the login page
    say(error instanceof ApiError ? `${fallback}: ${error.message}` : fallback);
  }

  // --- checking ----------------------------------------------------------------------------------------
  const scheduleCheck = debounce(() => validate(), CHECK_DELAY_MS);

  async function validate() {
    const seq = (checkSeq += 1);
    try {
      const report = await api.decoyValidate(state.text);
      if (stopped || seq !== checkSeq) return;
      state.report = report;
    } catch (error) {
      if (!stopped && seq === checkSeq) authOr(error, 'Cannot check the definition right now');
      return;
    }
    drawProblems();
    drawPickList();
  }

  function issuesOf(report) {
    if (!report) return [];
    return sortIssues([...report.errors.map((i) => ({ ...i, severity: 'error' })), ...report.warnings.map((i) => ({ ...i, severity: 'warning' }))]);
  }

  function drawProblems() {
    drawIssueList();
    saveButton.disabled = !canSave();
  }

  function drawIssueList() {
    const issues = issuesOf(state.report);
    if (editor) editor.setIssues(issues);
    clear(problems);
    if (!state.report) return;
    if (!issues.length) {
      const endpoints = state.report.summary ? state.report.summary.endpoints.length : 0;
      add(problems, h('p', { class: 'ok-line' }, `✓ No problems. ${plural(endpoints, 'endpoint')} checked, each answered once to make sure it renders.`));
      return;
    }
    const errors = issues.filter((i) => i.severity === 'error').length;
    add(problems, 
      h('p', { class: errors ? 'form-error' : 'warn-line' }, errors ? `${plural(errors, 'error')}${issues.length > errors ? `, ${plural(issues.length - errors, 'warning')}` : ''}: it cannot be saved until they are fixed.` : `${plural(issues.length, 'warning')}: it can be saved.`),
      h('ul', { class: 'issue-list' }, issues.map((issue) => h('li', {},
        h('span', { class: 'badge' }, issue.severity === 'error' ? '✕ error' : '! warning'), ' ',
        issue.line ? h('button', { class: 'link-btn', type: 'button', onclick: () => jumpTo(issue.line) }, `line ${issue.line}`) : h('span', { class: 'muted' }, 'whole file'), ' ',
        issue.message))));
  }

  function jumpTo(line) {
    if (state.mode !== 'yaml') showMode('yaml').then(() => editor.focusLine(line));
    else editor.focusLine(line);
  }

  const canSave = () => Boolean(state.info && state.info.writable && dirty() && state.report && state.report.ok && !state.saving);

  // --- the editor and the form -------------------------------------------------------------------------
  function onEditorChange(text) {
    state.text = text;
    state.form = null;
    afterTextChange();
  }

  function afterTextChange() {
    drawStatus();
    scheduleCheck();
    scheduleDiff();
    saveButton.disabled = true; // until the checker has seen this text
    discardButton.disabled = !dirty();
  }

  const scheduleBuild = debounce(() => buildFromForm(), BUILD_DELAY_MS);

  async function buildFromForm() {
    if (!state.form) return;
    const seq = (buildSeq += 1);
    try {
      const { text } = await api.decoyToYaml(buildDocument(state.form));
      if (stopped || seq !== buildSeq) return;
      state.text = text;
      editor.setText(text);
      afterTextChange();
    } catch (error) {
      if (!stopped && seq === buildSeq) authOr(error, 'The form cannot be turned into YAML');
    }
  }

  async function showMode(mode) {
    if (mode === state.mode) return;
    if (mode === 'form') {
      try {
        const { document, problems: found } = await api.decoyToForm(state.text);
        if (stopped) return;
        state.form = readDocument(document, schema.kinds, schema.static_types);
        if (found.length) state.report = { ...(state.report || {}), ok: false, errors: found, warnings: [] };
      } catch (error) {
        if (error instanceof ApiError && error.detail && error.detail.report) {
          state.report = error.detail.report;
          drawProblems();
          say('The form needs valid YAML to start from. Fix the problems listed below first.');
        } else authOr(error, 'Cannot open the form');
        return;
      }
      say('');
      clear(formHost);
      add(formHost, renderForm(state.form, schema, () => scheduleBuild()));
    } else {
      await scheduleBuild.flush();
    }
    state.mode = mode;
    yamlTab.setAttribute('aria-pressed', String(mode === 'yaml'));
    formTab.setAttribute('aria-pressed', String(mode === 'form'));
    editorHost.hidden = mode !== 'yaml';
    formHost.hidden = mode !== 'form';
    drawProblems();
  }

  // --- the diff against what is live --------------------------------------------------------------------
  const scheduleDiff = debounce(() => drawDiff(), 250);

  function drawDiff() {
    clear(diffBody);
    if (!state.loaded) return;
    const against = state.info.source === 'shipped' ? 'the shipped definition' : `version ${state.info.version}`;
    const { ops, coarse, changed } = diffLines(state.baseText, state.text);
    if (!changed) { add(diffBody, h('p', { class: 'empty' }, `No changes from ${against}.`)); return; }
    const { added, removed } = countChanges(ops);
    const shown = collapseUnchanged(ops, 2);
    const rows = shown.slice(0, MAX_DIFF_ROWS);
    add(diffBody, 
      h('p', {}, `Compared with ${against}: `, h('strong', {}, `+${added}`), ' added, ', h('strong', {}, `−${removed}`), ' removed.',
        coarse ? h('span', { class: 'note' }, ' (too large to match line by line, so shown as one block.)') : null),
      h('div', { class: 'diff-lines', role: 'table', 'aria-label': 'Changed lines' }, rows.map((op) => (op.type === 'gap'
        ? h('div', { class: 'diff-row gap', role: 'row' }, h('span', { role: 'cell' }, `… ${plural(op.count, 'unchanged line')} …`))
        : h('div', { class: `diff-row ${op.type}`, role: 'row' },
          h('span', { class: 'ln', role: 'cell' }, op.oldLine ?? ''), h('span', { class: 'ln', role: 'cell' }, op.newLine ?? ''),
          h('span', { class: 'mark', role: 'cell', 'aria-label': { add: 'added', del: 'removed', same: 'unchanged' }[op.type] }, { add: '+', del: '−', same: ' ' }[op.type]),
          h('code', { role: 'cell' }, op.text || ' '))))),
      shown.length > rows.length ? h('p', { class: 'note' }, `${plural(shown.length - rows.length, 'more block')} not shown.`) : null);
  }

  // --- previewing --------------------------------------------------------------------------------------
  function drawPickList() {
    const endpoints = state.report && state.report.summary ? state.report.summary.endpoints : [];
    const previous = pickSelect.value;
    clear(pickSelect);
    add(pickSelect, h('option', { value: '' }, endpoints.length ? 'Pick an endpoint…' : 'No endpoints'));
    endpoints.forEach((endpoint, index) => add(pickSelect, h('option', { value: String(index) }, `${endpoint.methods.join('/')} ${endpoint.path}`)));
    pickSelect.value = previous && Number(previous) < endpoints.length ? previous : '';
  }

  function pick(index) {
    const endpoints = state.report && state.report.summary ? state.report.summary.endpoints : [];
    const endpoint = endpoints[Number(index)];
    if (!endpoint) return;
    pathInput.value = samplePath(endpoint.path);
    methodSelect.value = endpoint.methods[0];
    runPreview();
  }

  async function runPreview() {
    clear(previewBody);
    add(previewBody, h('p', { class: 'muted' }, 'Asking the decoy…'));
    try {
      const answer = await api.decoyPreview(state.text, methodSelect.value, pathInput.value);
      if (stopped) return;
      let body = answer.body;
      try { body = JSON.stringify(JSON.parse(answer.body), null, 2); } catch { /* not JSON: shown as it is */ }
      clear(previewBody);
      add(previewBody, 
        h('p', {}, h('span', { class: 'badge' }, `HTTP ${answer.status}`), ' ', h('span', { class: 'muted' }, `${answer.bytes} bytes${answer.truncated ? ', cut here for display' : ''}`)),
        h('pre', { class: 'code-block', tabindex: 0, 'aria-label': 'Sample answer' }, h('code', {}, body)));
    } catch (error) {
      if (stopped) return;
      clear(previewBody);
      if (error instanceof ApiError && error.status === 422) add(previewBody, h('p', { class: 'form-error' }, 'The definition has errors, so the decoy cannot answer yet. Fix them first.'));
      else if (!(error instanceof AuthError)) add(previewBody, h('p', { class: 'form-error' }, `Preview failed: ${error.message}`));
    }
  }

  // --- saving and versions ---------------------------------------------------------------------------------
  async function save() {
    if (!canSave()) return;
    await scheduleBuild.flush();
    state.saving = true;
    saveButton.disabled = true;
    say('Saving…', { keep: true });
    try {
      const result = await api.decoySave(state.text, noteInput.value, state.info.version);
      if (stopped) return;
      noteInput.value = '';
      draft = null;
      say(result.unchanged ? 'Nothing to save: this is already the live definition.'
        : `Saved as version ${result.version}. The decoy and the Gate pick it up within a few seconds.${result.warnings && result.warnings.length ? ` ${plural(result.warnings.length, 'warning')} came with it.` : ''}`);
      await load({ keepText: false });
    } catch (error) {
      if (stopped) return;
      if (error instanceof ApiError && error.status === 422 && error.detail && error.detail.report) {
        state.report = error.detail.report;
        drawProblems();
        say('Not saved: the definition has errors.');
      } else if (error instanceof ApiError && error.status === 409) {
        say(`Not saved: version ${error.detail ? error.detail.current : 'a newer one'} was saved after you opened this page. Your text is kept; reload to start from the newer version, then apply your changes again.`);
        state.info.version = -1; // forces a reload before the next save
        offerReload();
      } else authOr(error, 'Not saved');
    } finally {
      state.saving = false;
      saveButton.disabled = !canSave();
    }
  }

  function offerReload() {
    add(banner, ' ', h('button', { class: 'btn', type: 'button', onclick: async () => { await load({ keepText: true }); say('Reloaded. Your edits are still in the editor, now compared with the newest version.'); } }, 'Reload, keep my edits'));
  }

  function discard() {
    state.text = state.baseText;
    state.form = null;
    editor.setText(state.baseText);
    draft = null;
    if (state.mode === 'form') { showMode('yaml'); }
    say('Changes discarded.');
    state.report = state.info.report;
    drawProblems();
    drawStatus();
    drawDiff();
    discardButton.disabled = true;
    saveButton.disabled = true;
  }

  async function loadVersion(number) {
    try {
      const { text } = await api.decoyVersion(number);
      if (stopped) return;
      if (state.mode === 'form') await showMode('yaml');
      state.text = text;
      state.form = null;
      editor.setText(text);
      afterTextChange();
      say(`Version ${number} is in the editor but not saved. Save it to make it live again, or use Roll back.`);
      editor.focusLine(1);
    } catch (error) { authOr(error, 'Cannot read that version'); }
  }

  async function rollback(number) {
    state.confirming = null;
    try {
      const result = await api.decoyRollback(number, state.info.version);
      if (stopped) return;
      draft = null;
      say(`Rolled back to version ${number}, saved as version ${result.version}. The decoy and the Gate pick it up within a few seconds.`);
      await load({ keepText: false });
    } catch (error) {
      if (stopped) return;
      if (error instanceof ApiError && error.status === 409) { say('Another save happened first. Reload and try again.'); await load({ keepText: true }); }
      else if (error instanceof ApiError && error.status === 422) say('That version no longer passes the checks, so it cannot be rolled back to. Load it into the editor to see why.');
      else authOr(error, 'Cannot roll back');
    }
  }

  function drawVersions() {
    clear(versionsBody);
    const { info } = state;
    if (!info) return;
    if (!info.versions.length) {
      add(versionsBody, h('p', { class: 'empty' }, 'Nothing has been saved yet: the decoy is using the shipped definition. The first save becomes version 1.'));
      return;
    }
    add(versionsBody, h('div', { class: 'table-scroll' }, h('table', { class: 'data-table wide-table' },
      h('caption', { class: 'visually-hidden' }, 'Saved versions of the decoy definition, newest first'),
      h('thead', {}, h('tr', {}, ['Version', 'Saved', 'Note', 'Size', 'Fingerprint', ''].map((t) => h('th', { scope: 'col' }, t)))),
      h('tbody', {}, info.versions.map((v) => {
        const live = v.version === info.version;
        const confirming = state.confirming === v.version;
        return h('tr', {},
          h('th', { scope: 'row' }, `v${v.version}`, live ? h('span', { class: 'badge flag-good' }, 'live') : null),
          h('td', { class: 'nowrap' }, when(v.at)),
          h('td', {}, v.note || h('span', { class: 'muted' }, '–')),
          h('td', { class: 'num' }, `${v.bytes} B`),
          h('td', {}, h('code', {}, v.sha256.slice(0, 10))),
          h('td', { class: 'row-actions' },
            h('button', { class: 'btn', type: 'button', onclick: () => loadVersion(v.version) }, 'Open in editor'),
            live ? null : (confirming
              ? [h('button', { class: 'btn primary', type: 'button', onclick: () => rollback(v.version) }, `Confirm: make v${v.version} live`), h('button', { class: 'btn', type: 'button', onclick: () => { state.confirming = null; drawVersions(); } }, 'Cancel')]
              : h('button', { class: 'btn', type: 'button', disabled: !info.writable, onclick: () => { state.confirming = v.version; drawVersions(); } }, 'Roll back'))));
      })))),
    info.versions.length >= 20 ? h('p', { class: 'note' }, 'The newest 20 are listed.') : null);
  }

  function drawStatus() {
    clear(status);
    const { info } = state;
    if (!info) return;
    add(status, 
      h('span', { class: 'badge' }, info.source === 'shipped' ? 'Live: the shipped definition' : `Live: version ${info.version}`),
      dirty() ? h('span', { class: 'badge flag-warning' }, 'Unsaved changes') : h('span', { class: 'muted' }, 'Everything shown is saved.'),
      info.writable ? null : h('span', { class: 'badge flag-critical' }, 'Read-only: the dashboard cannot write the decoy folder'));
  }

  // --- loading ------------------------------------------------------------------------------------------------
  async function load({ keepText }) {
    try {
      const [info, loadedSchema] = await Promise.all([api.decoyDefinition(), schema ? Promise.resolve(schema) : api.decoySchema()]);
      if (stopped) return;
      schema = loadedSchema;
      const keep = keepText ? state.text : (draft && draft.base === info.version ? draft.text : info.text);
      state.info = info;
      state.baseText = info.text;
      state.text = keep;
      state.loaded = true;
      state.report = keep === info.text ? info.report : state.report;
      state.form = null;
      if (!editor) {
        editor = createEditor(editorHost, { text: keep, onChange: onEditorChange, label: 'Decoy definition, YAML' });
        ['GET', ...schema.methods.filter((m) => m !== 'GET')].forEach((m) => add(methodSelect, h('option', { value: m }, m)));
      } else editor.setText(keep);
      if (state.mode === 'form') await showMode('yaml');
      drawStatus();
      drawProblems();
      drawPickList();
      drawDiff();
      drawVersions();
      discardButton.disabled = !dirty();
      saveButton.disabled = !canSave();
      if (keep !== info.text) scheduleCheck();
      if (!info.writable) say('The dashboard cannot write the decoy folder, so you can edit, check and preview here but not save. On the host, run: mkdir -p data/decoy-config && chown 10003 data/decoy-config');
    } catch (error) {
      if (stopped) return;
      if (error instanceof ApiError && error.status === 503) say(`The decoy configuration is not available: ${error.message}`);
      else authOr(error, 'Cannot load the decoy definition');
    }
  }

  const leaving = (event) => { if (dirty()) { event.preventDefault(); event.returnValue = ''; } };
  window.addEventListener('beforeunload', leaving);

  // --- the page ----------------------------------------------------------------------------------------------------
  add(root, 
    h('h1', { class: 'page-title' }, 'Decoy'),
    h('p', { class: 'subtitle' }, 'What the decoy pretends to be. A saved definition reaches the decoy and the Gate within a few seconds, and an invalid one is never saved.'),
    banner, status,
    h('section', { class: 'card', 'aria-labelledby': 'editor-title' },
      h('div', { class: 'card-head' }, h('div', {}, h('h2', { id: 'editor-title' }, 'Definition'), h('p', { class: 'subtitle' }, 'Tab moves on to the next control; Ctrl or Cmd with ] indents.')),
        h('div', { class: 'segmented', role: 'group', 'aria-label': 'Edit as' }, yamlTab, formTab)),
      editorHost, formHost, problems,
      h('div', { class: 'save-row' }, noteInput, saveButton, discardButton)),
    h('div', { class: 'grid-two' },
      h('section', { class: 'card', 'aria-labelledby': 'preview-title' }, h('h2', { id: 'preview-title' }, 'Preview'),
        h('p', { class: 'subtitle' }, 'What the decoy would answer, using the text above (saved or not). Fake data, made fresh each time.'),
        h('div', { class: 'row-inline preview-controls' }, pickSelect, methodSelect, pathInput, h('button', { class: 'btn', type: 'button', onclick: () => runPreview() }, 'Preview')),
        previewBody),
      h('section', { class: 'card', 'aria-labelledby': 'diff-title' }, h('h2', { id: 'diff-title' }, 'Changes'), diffBody)),
    h('section', { class: 'card', 'aria-labelledby': 'versions-title' }, h('h2', { id: 'versions-title' }, 'Versions'),
      h('p', { class: 'subtitle' }, 'Every save is kept. Rolling back saves the old text as a new version, so history is never lost.'), versionsBody));

  load({ keepText: false });

  return {
    unmount() {
      stopped = true;
      scheduleCheck.cancel(); scheduleBuild.cancel(); scheduleDiff.cancel();
      window.removeEventListener('beforeunload', leaving);
      draft = dirty() ? { text: state.text, base: state.info.version } : null;
      if (editor) editor.destroy();
      clear(root);
    },
  };
}
