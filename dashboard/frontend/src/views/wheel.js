// What the Wheel has learned: turns, instant rules and retrained models. Read-only.

import { api, AuthError } from '../api.js';
import { clear, h } from '../dom.js';

const REFRESH_MS = 15_000;

const when = (iso) => (iso ? new Intl.DateTimeFormat(undefined, { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(iso)) : '–');
const num = (value) => (typeof value === 'number' ? String(value) : '–');

function table(caption, headers, rows, emptyText) {
  if (!rows.length) return h('p', { class: 'empty' }, emptyText);
  return h('div', { class: 'table-scroll' }, h('table', { class: 'data-table' },
    h('caption', { class: 'visually-hidden' }, caption),
    h('thead', {}, h('tr', {}, headers.map((t) => h('th', { scope: 'col' }, t)))),
    h('tbody', {}, rows)));
}

const turnRow = (t) => {
  const s = t.summary || {};
  const model = s.model && s.model.status ? s.model.status : '–';
  return h('tr', {}, h('th', { scope: 'row' }, `#${t.id}`), h('td', { class: 'nowrap' }, when(t.started_at)), h('td', {}, h('span', { class: 'badge' }, t.status)),
    h('td', { class: 'num' }, num(s.kept)), h('td', { class: 'num' }, num(s.families)), h('td', { class: 'num' }, num(s.rules_new)), h('td', {}, model), h('td', {}, s.awareness || '–'));
};

const ruleRow = (r) => {
  const state = r.retired_at ? `retired (${r.retired_reason || 'no reason recorded'})` : (Date.parse(r.expires_at) < Date.now() ? 'expired' : 'active');
  return h('tr', {}, h('th', { scope: 'row' }, r.rule_id), h('td', {}, h('code', {}, r.pattern)), h('td', { class: 'num' }, num(r.family_size)),
    h('td', { class: 'num' }, num(r.covers)), h('td', { class: 'nowrap' }, when(r.expires_at)), h('td', {}, state));
};

const modelRow = (m) => {
  const metrics = m.metrics && typeof m.metrics === 'object'
    ? Object.entries(m.metrics).filter(([, v]) => typeof v === 'number').slice(0, 6).map(([k, v]) => `${k} ${Number.isInteger(v) ? v : v.toFixed(3)}`).join(' · ') : '–';
  const failures = Array.isArray(m.failures) && m.failures.length ? m.failures.join('; ') : '–';
  return h('tr', {}, h('th', { scope: 'row' }, `#${m.id}`), h('td', { class: 'num nowrap' }, `turn ${m.turn}`), h('td', {}, h('span', { class: 'badge' }, m.status)),
    h('td', { class: 'num' }, m.version === null ? '–' : `v${m.version}`), h('td', {}, metrics), h('td', {}, failures));
};

export function mountWheel(root) {
  let stopped = false;
  const body = h('div', { class: 'stack' });
  const banner = h('p', { class: 'banner', role: 'status', hidden: true });

  async function load() {
    try {
      const { turns, rules, models } = await api.wheel();
      if (stopped) return;
      banner.hidden = true;
      clear(body);
      body.append(
        h('section', { class: 'card', 'aria-labelledby': 'turns-title' }, h('h2', { id: 'turns-title' }, 'Turns'),
          table('Recent Wheel turns', ['Turn', 'Started', 'Status', 'Kept', 'Families', 'New rules', 'Model', 'Awareness'], turns.map(turnRow),
            'The Wheel has not run a turn yet. Start it with the wheel compose profile.')),
        h('section', { class: 'card', 'aria-labelledby': 'rules-title2' }, h('h2', { id: 'rules-title2' }, 'Learned rules'),
          table('Rules the Wheel learned', ['Rule', 'Pattern', 'Family', 'Covers', 'Expires', 'State'], rules.map(ruleRow), 'No rules have been learned.')),
        h('section', { class: 'card', 'aria-labelledby': 'models-title' }, h('h2', { id: 'models-title' }, 'Retrained models'),
          table('Model candidates and the exam result', ['Candidate', 'Turn', 'Result', 'Version', 'Exam figures', 'Reasons it failed'], models.map(modelRow),
            'No retraining has been attempted yet.')));
    } catch (error) {
      if (error instanceof AuthError || stopped) return;
      banner.hidden = false;
      banner.textContent = `Could not load the Wheel's results: ${error.message}`;
    }
  }

  root.append(h('h1', { class: 'page-title' }, 'The Wheel'),
    h('p', { class: 'muted' }, 'Read-only. The Wheel runs in its own container and learns only from sessions confirmed hostile.'), banner, body);
  load();
  const timer = setInterval(load, REFRESH_MS);
  return { unmount() { stopped = true; clearInterval(timer); root.replaceChildren(); } };
}
