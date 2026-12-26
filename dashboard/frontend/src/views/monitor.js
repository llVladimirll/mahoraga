// The live monitor: what the firewall is doing right now, and over the chosen window.

import { api, ApiError, AuthError } from '../api.js';
import { createRateChart, createRuleBars } from '../chart.js';
import { clear, h } from '../dom.js';
import { connect } from '../live.js';
import {
  CATEGORIES, WINDOWS, canExempt, categoryOf, clockTime, dayLabel, describeExemption, describeRequest, formatCount, lengthChoices,
  levelInfo, mergeRules, scoreText, summarize, timeLeft,
} from '../logic.js';

const MAX_ROWS = 300;
const STATS_EVERY_MS = 5000;
const AWARENESS_EVERY_MS = 30_000;
const EXEMPTIONS_EVERY_MS = 30_000;
const FALLBACK_LIMITS = { defaultDays: 7, maxDays: 30 }; // until the server says otherwise
const STORAGE_KEY = 'mahoraga.window';

const STATUS_TEXT = {
  connecting: 'Connecting…',
  live: 'Live',
  reconnecting: 'Reconnecting…',
  database: "Waiting for the Gate's database",
};

function tile(label, hint, tone = '') {
  const value = h('strong', { class: 'tile-value' }, '–');
  return { element: h('div', { class: `tile ${tone}` }, h('span', { class: 'tile-label' }, label), value, h('span', { class: 'tile-hint' }, hint)),
    set: (n) => { value.textContent = formatCount(n); } };
}

function awarenessCard() {
  const badge = h('span', { class: 'badge' });
  const counts = h('p', { class: 'muted' });
  const since = h('p', { class: 'muted' });
  const changes = h('ol', { class: 'changes' });
  const element = h('section', { class: 'card', 'aria-labelledby': 'awareness-title' },
    h('h2', { id: 'awareness-title' }, 'Awareness level'), h('div', { class: 'awareness-now' }, badge), counts, since, changes);

  function setLevel(now) {
    const info = levelInfo(now.level);
    badge.className = `badge tone-${info.tone}`;
    badge.replaceChildren(h('span', { 'aria-hidden': 'true' }, info.icon), ' ', info.label);
    const thefts = now.thefts ? `, ${now.thefts} stolen honeytoken${now.thefts === 1 ? '' : 's'}` : '';
    counts.textContent = now.level === 'unknown' ? 'The level cannot be read right now.'
      : `${now.events} hostile event${now.events === 1 ? '' : 's'} from ${now.sessions} source${now.sessions === 1 ? '' : 's'} in the last 10 minutes${thefts}.`;
    since.textContent = now.since ? `At this level since ${clockTime(new Date(now.since * 1000).toISOString())}.` : '';
  }
  function setChanges(list) {
    clear(changes);
    for (const c of list.slice(0, 6)) {
      changes.append(h('li', {}, h('span', { class: 'muted' }, clockTime(c.ts)), ' ', `${c.from_level} → ${c.to_level}`,
        h('span', { class: 'muted' }, ` · ${c.sessions} source${c.sessions === 1 ? '' : 's'}`)));
    }
    if (!list.length) changes.append(h('li', { class: 'muted' }, 'No changes recorded yet.'));
  }
  setLevel({ level: 'unknown' });
  return { element, setLevel, setChanges };
}

function hitsCard() {
  const list = h('ol', { class: 'hit-list' });
  const element = h('section', { class: 'card', 'aria-labelledby': 'hits-title' },
    h('h2', { id: 'hits-title' }, 'Confirmed attackers'),
    h('p', { class: 'subtitle' }, 'trap hits and stolen honeytokens, newest first'), list);
  return {
    element,
    update(rows) {
      clear(list);
      for (const r of rows.slice(0, 6)) {
        list.append(h('li', {}, h('span', { class: 'muted nowrap' }, clockTime(r.ts)), ' ', h('span', { class: 'badge cat-confirmed' }, r.action),
          h('span', { class: 'hit-where' }, `${r.client_ip} → ${describeRequest(r, 40)}`)));
      }
      if (!rows.length) list.append(h('li', { class: 'muted' }, 'None so far.'));
    },
  };
}

/** The patterns the Gate currently lets through, with a button to take each one back. */
function exemptionsCard(onChange) {
  const list = h('ol', { class: 'exempt-list' });
  const message = h('p', { class: 'muted', role: 'status' });
  const element = h('section', { class: 'card', 'aria-labelledby': 'exempt-title' },
    h('h2', { id: 'exempt-title' }, 'Marked as normal'),
    h('p', { class: 'subtitle' }, 'patterns the Gate lets through for a limited time, soonest to expire first'), message, list);

  async function revoke(entry, button) {
    button.disabled = true;
    try {
      await api.unexempt(entry.fingerprint);
    } catch (error) {
      if (error instanceof AuthError) return;
      if (!(error instanceof ApiError && error.status === 404)) { // 404: it expired a moment ago, which is what was wanted
        message.textContent = `Could not revoke it: ${error.message}`;
        button.disabled = false;
        return;
      }
    }
    message.textContent = '';
    onChange();
  }

  return {
    element,
    setMessage: (text) => { message.textContent = text; },
    update(entries) {
      message.textContent = '';
      clear(list);
      for (const entry of entries) {
        const what = describeExemption(entry);
        const button = h('button', { class: 'btn', type: 'button', 'aria-label': `Revoke the exemption for ${what}`, onclick: () => revoke(entry, button) }, 'Revoke');
        list.append(h('li', {}, h('span', { class: 'badge' }, timeLeft(entry.seconds_left)), h('span', { class: 'exempt-what' }, what),
          entry.detail ? h('code', {}, entry.detail) : null, entry.note ? h('span', { class: 'muted' }, entry.note) : null, button));
      }
      if (!entries.length) list.append(h('li', { class: 'muted' }, 'Nothing is marked as normal.'));
    },
  };
}

/** The "mark as normal" controls shown inside a flagged row. Only a row id goes to the server, which looks the pattern up itself. */
function exemptBox(row, limits, onChange) {
  const choices = lengthChoices(limits.defaultDays, limits.maxDays);
  const days = h('select', { 'aria-label': 'For how long' },
    ...choices.map((n) => h('option', { value: n, selected: n === limits.defaultDays }, dayLabel(n))));
  const note = h('input', { type: 'text', maxlength: 200, placeholder: 'Why? (optional)', 'aria-label': 'Note' });
  const message = h('p', { class: 'muted', role: 'status' });
  const button = h('button', { class: 'btn', type: 'button', onclick: async () => {
    button.disabled = true;
    message.textContent = 'Saving…';
    try {
      const entry = await api.exempt(row.id, Number(days.value), note.value);
      message.textContent = `Done: the Gate lets this pattern through for ${timeLeft(entry.expires - entry.created)}.`;
      onChange();
    } catch (error) {
      if (error instanceof AuthError) return;
      message.textContent = `Could not save it: ${error.message}`;
    } finally {
      button.disabled = false;
    }
  } }, 'Mark as normal');
  return h('div', { class: 'exempt-box' },
    h('p', { class: 'muted' }, 'If this was a false alarm: the Gate will let this exact request pattern through for everyone, not only this client. '
      + 'A fixed rule or a danger signal still stops it.'),
    h('div', { class: 'exempt-controls' }, days, note, button), message);
}

function createFeed(getLimits, onExemptionsChange) {
  const entries = [];
  let pending = [];
  let paused = false;
  const filter = { category: 'all', text: '' };

  const body = h('tbody');
  const empty = h('p', { class: 'empty' }, 'Waiting for the first event…');
  const pauseButton = h('button', { class: 'btn', type: 'button', onclick: () => setPaused(!paused) }, 'Pause');
  const categorySelect = h('select', { 'aria-label': 'Show only', onchange: (e) => { filter.category = e.target.value; refilter(); } },
    h('option', { value: 'all' }, 'Everything'), ...[...CATEGORIES, { id: 'confirmed', label: 'Confirmed attackers' }].map((c) => h('option', { value: c.id }, c.label)));
  const search = h('input', { type: 'search', placeholder: 'Search path, client, rule…', 'aria-label': 'Search the feed', maxlength: 200,
    oninput: (e) => { filter.text = e.target.value.trim().toLowerCase(); refilter(); } });

  const element = h('section', { class: 'card feed-card', 'aria-labelledby': 'feed-title' },
    h('div', { class: 'card-head' }, h('h2', { id: 'feed-title' }, 'Live feed'), h('div', { class: 'toolbar-inline' }, categorySelect, search, pauseButton)),
    h('div', { class: 'table-scroll' }, h('table', { class: 'data-table feed-table' },
      h('thead', {}, h('tr', {}, ...['Time', 'Client', 'Request', 'Rule', 'Action', 'Score'].map((t) => h('th', { scope: 'col' }, t)))), body)),
    empty);

  const matches = (d) => {
    if (filter.category !== 'all' && categoryOf(d.action) !== filter.category) return false;
    if (!filter.text) return true;
    return [d.path, d.query, d.client_ip, d.rule, d.action, d.session || ''].join(' ').toLowerCase().includes(filter.text);
  };

  function updateEmpty() {
    const visible = entries.some((e) => !e.row.hidden);
    empty.hidden = visible;
    empty.textContent = entries.length ? 'No events match the filter.' : 'Waiting for the first event…';
  }

  function refilter() {
    for (const e of entries) {
      e.row.hidden = !matches(e.data);
      if (e.row.hidden) { e.detail.hidden = true; e.row.setAttribute('aria-expanded', 'false'); }
    }
    updateEmpty();
  }

  function build(d) {
    const category = categoryOf(d.action);
    const cell = h('td', { colspan: 6 }, h('dl', { class: 'detail-list' },
      ...[['Event', `#${d.id}`], ['Time', d.ts], ['Client', d.client_ip], ['Session', d.session || '–'], ['Method', d.method], ['Path', d.path],
        ['Query', d.query || '–'], ['Rule', d.rule], ['Action', d.action], ['Verdict', d.verdict || '–'], ['Model score', scoreText(d.score)],
        ['Anomaly score', scoreText(d.anomaly)], ...(d.detail ? [['Summary', d.detail]] : [])]
        .flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, h('code', {}, v))]))); // all text: never markup
    const detail = h('tr', { class: 'detail', hidden: true }, cell);
    let boxAdded = false;
    const row = h('tr', { class: `row cat-${category} fresh`, tabindex: 0, 'aria-expanded': 'false',
      onclick: () => toggle(), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } } },
    h('td', { class: 'nowrap', title: d.ts }, clockTime(d.ts)),
    h('td', { class: 'nowrap' }, d.client_ip),
    h('td', { class: 'request' }, h('span', { class: 'method' }, d.method), ' ', describeRequest(d)),
    h('td', {}, d.rule),
    h('td', {}, h('span', { class: `badge cat-${category}` }, d.action)),
    h('td', { class: 'num' }, scoreText(d.score)));
    function toggle() {
      detail.hidden = !detail.hidden;
      if (!detail.hidden && !boxAdded && canExempt(d)) { // built on first open, so it uses the limits the server last reported
        boxAdded = true;
        cell.append(exemptBox(d, getLimits(), onExemptionsChange));
      }
      row.setAttribute('aria-expanded', String(!detail.hidden));
    }
    row.hidden = !matches(d);
    setTimeout(() => row.classList.remove('fresh'), 2000);
    return { data: d, row, detail };
  }

  function insert(d) {
    const entry = build(d);
    entries.unshift(entry);
    body.prepend(entry.row, entry.detail); // newest on top
    while (entries.length > MAX_ROWS) {
      const old = entries.pop();
      old.row.remove();
      old.detail.remove();
    }
    updateEmpty();
  }

  function setPaused(value) {
    paused = value;
    if (!paused) { pending.forEach(insert); pending = []; }
    pauseButton.textContent = paused ? 'Resume' : 'Pause';
    pauseButton.setAttribute('aria-pressed', String(paused));
  }

  return {
    element,
    add(row) {
      if (paused) { pending.push(row); pauseButton.textContent = `Resume (${pending.length} new)`; } else insert(row);
    },
    addMany: (rows) => rows.forEach(insert),
  };
}

function segmented(label, options, selected, onSelect) {
  const buttons = options.map((o) => h('button', { type: 'button', class: 'seg-btn', 'aria-pressed': String(o.id === selected), dataset: { id: o.id },
    onclick: () => { buttons.forEach((b) => b.setAttribute('aria-pressed', String(b === buttons[options.indexOf(o)]))); onSelect(o); } }, o.label));
  return h('div', { class: 'segmented', role: 'group', 'aria-label': label }, buttons);
}

export function mountMonitor(root) {
  let windowId = localStorage.getItem(STORAGE_KEY);
  if (!WINDOWS.some((w) => w.id === windowId)) windowId = '1h';
  let generation = 0;
  let stopped = false;
  const timers = [];
  let liveFeed = null;

  const chart = createRateChart();
  const rules = createRuleBars();
  const awareness = awarenessCard();
  const hits = hitsCard();
  let limits = FALLBACK_LIMITS;
  const exemptions = exemptionsCard(() => refreshExemptions());
  const feed = createFeed(() => limits, () => refreshExemptions());
  const tiles = {
    blocked: tile('Blocked', 'stopped by a rule, the model or Exit Guard', 'tone-block'),
    throttled: tile('Throttled', 'over the rate limit'),
    decoyed: tile('Sent to decoy', 'answered with fake data'),
    logged: tile('Logged only', 'recorded, request forwarded'),
    confirmed: tile('Confirmed attackers', 'trap hits and stolen honeytokens'),
    clients: tile('Distinct clients', 'addresses seen in the log'),
  };
  const clients = h('ol', { class: 'client-list' });
  const status = h('span', { class: 'pill', 'aria-live': 'polite' });
  const banner = h('p', { class: 'banner', role: 'status', hidden: true });

  const setStatus = (state) => {
    status.dataset.state = state;
    status.replaceChildren(h('span', { class: 'dot', 'aria-hidden': 'true' }), STATUS_TEXT[state] || state);
  };

  async function refreshStats(showBusy) {
    const mine = ++generation;
    const win = WINDOWS.find((w) => w.id === windowId);
    if (showBusy) chart.setBusy(true);
    try {
      const stats = await api.stats(win.id);
      if (mine !== generation || stopped) return; // a newer request (another window) owns the screen
      const totals = summarize(stats.by_action);
      for (const id of Object.keys(totals)) tiles[id].set(totals[id]);
      tiles.clients.set(stats.total.clients);
      chart.update(stats.per_minute, win.minutes);
      rules.update(mergeRules(stats.by_rule));
      refreshHits();
      clear(clients);
      for (const c of stats.top_clients) clients.append(h('li', {}, h('span', {}, c.client_ip), h('strong', {}, formatCount(c.n))));
      if (!stats.top_clients.length) clients.append(h('li', { class: 'muted' }, 'No clients yet.'));
      banner.hidden = true;
    } catch (error) {
      if (error instanceof AuthError || stopped) return;
      banner.hidden = false;
      banner.textContent = error instanceof ApiError && error.status === 503
        ? "The Gate has not created its database yet. Start the Gate and this page will fill in."
        : `Could not load the statistics: ${error.message}`;
    } finally {
      if (mine === generation) chart.setBusy(false);
    }
  }

  async function refreshHits() {
    try {
      const { rows } = await api.decoyHits();
      if (!stopped) hits.update(rows);
    } catch { /* the stats banner already tells the user something is wrong */ }
  }

  async function refreshAwareness() {
    try {
      const data = await api.awareness();
      if (stopped) return;
      awareness.setLevel(data.now);
      awareness.setChanges(data.changes);
    } catch { /* the stats banner already tells the user something is wrong */ }
  }

  async function refreshExemptions() {
    try {
      const data = await api.exemptions();
      if (stopped) return;
      limits = { defaultDays: data.default_days, maxDays: data.max_days };
      exemptions.update(data.exemptions);
    } catch (error) {
      if (error instanceof AuthError || stopped) return;
      exemptions.setMessage('The exemptions cannot be read right now.');
    }
  }

  async function start() {
    refreshStats(false);
    refreshAwareness();
    refreshExemptions();
    let after = 0;
    try {
      const { rows } = await api.attacks({ limit: 100 });
      if (stopped) return;
      feed.addMany(rows);
      if (rows.length) after = rows[rows.length - 1].id;
    } catch (error) {
      if (!(error instanceof AuthError) && !(error instanceof ApiError && error.status === 503)) throw error;
    }
    if (stopped) return;
    let lastLevel = null;
    liveFeed = connect({
      after,
      onAttack: (row) => feed.add(row),
      onAwareness: (now) => {
        awareness.setLevel(now);
        if (lastLevel !== null && lastLevel !== now.level) refreshAwareness(); // a change: fetch the history line too
        lastLevel = now.level;
      },
      onStatus: setStatus,
      onLost: () => api.me().catch(() => {}), // a 401 here sends the user back to the login page
    });
    timers.push(setInterval(() => refreshStats(false), STATS_EVERY_MS), setInterval(refreshAwareness, AWARENESS_EVERY_MS),
      setInterval(refreshExemptions, EXEMPTIONS_EVERY_MS));
  }

  setStatus('connecting');
  root.append(
    h('div', { class: 'toolbar' },
      segmented('Time window', WINDOWS, windowId, (win) => { windowId = win.id; localStorage.setItem(STORAGE_KEY, win.id); refreshStats(true); }),
      status),
    banner,
    h('div', { class: 'tiles' }, ...Object.values(tiles).map((t) => t.element)),
    h('div', { class: 'grid-main' }, chart.element,
      h('div', { class: 'side' }, awareness.element,
        h('section', { class: 'card', 'aria-labelledby': 'clients-title' }, h('h2', { id: 'clients-title' }, 'Busiest clients'), clients))),
    h('div', { class: 'grid-two' }, rules.element, hits.element),
    exemptions.element,
    feed.element,
  );
  start();

  return {
    unmount() {
      stopped = true;
      timers.forEach(clearInterval);
      if (liveFeed) liveFeed.close();
      root.replaceChildren();
    },
  };
}
