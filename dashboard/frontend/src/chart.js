// The two charts of the monitor: stacked columns of what the firewall did over time, and ranked bars of the rules
// that fired. Plain SVG built with the safe element builder (see dom.js); colours come from CSS variables so the
// light and dark palettes swap in one place.

import { h, s, clear } from './dom.js';
import { CATEGORIES, CHART_ORDER, bucketize, describeBucket, formatCount, formatTime, niceScale, stackSegments } from './logic.js';

const W = 800;
const H = 320;
const MARGIN = { left: 44, right: 8, top: 10, bottom: 28 };
const PLOT_W = W - MARGIN.left - MARGIN.right;
const PLOT_H = H - MARGIN.top - MARGIN.bottom;
const MAX_BAR = 24; // a column never fills its slot: the rest is air
const LABEL_COUNT = 5;

/** A rectangle with its two top corners rounded and its bottom edge square on the baseline. */
function roundedTop(x, y, width, height, radius) {
  const r = Math.max(0, Math.min(radius, height, width / 2));
  return `M${x},${y + height}V${y + r}Q${x},${y} ${x + r},${y}H${x + width - r}Q${x + width},${y} ${x + width},${y + r}V${y + height}Z`;
}

/** Hatching for people who cannot rely on colour: used in forced-colors mode and in print (see style.css). */
function texturePatterns() {
  const lines = (id, angle, spacing) => s('pattern', { id, width: spacing, height: spacing, patternUnits: 'userSpaceOnUse', patternTransform: `rotate(${angle})` },
    s('line', { x1: 0, y1: 0, x2: 0, y2: spacing, class: 'texture-line', 'stroke-width': 1.5 }));
  return s('defs', {}, lines('texture-blocked', 45, 4), lines('texture-throttled', 135, 4), lines('texture-decoyed', 45, 8), lines('texture-logged', 135, 8));
}

export function createRateChart() {
  let view = null; // what is on screen: {buckets, size, windowMinutes}
  let active = -1;

  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', tabindex: 0, role: 'group' });
  const tooltip = h('div', { class: 'tooltip', role: 'tooltip', hidden: true });
  const live = h('p', { class: 'visually-hidden', 'aria-live': 'polite' });
  const legend = h('ul', { class: 'legend' });
  const tableView = h('div', { class: 'table-view', hidden: true });
  const frame = h('div', { class: 'chart-frame' }, svg, tooltip);
  const scroller = h('div', { class: 'chart-scroll' }, frame); // narrow screens scroll the chart sideways and keep its text legible
  const toggle = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', onclick: () => {
    const showTable = toggle.getAttribute('aria-pressed') !== 'true';
    toggle.setAttribute('aria-pressed', String(showTable));
    toggle.textContent = showTable ? 'Chart' : 'Table';
    tableView.hidden = !showTable;
    scroller.hidden = showTable;
  } }, 'Table');
  const subtitle = h('p', { class: 'subtitle' });
  const element = h('section', { class: 'card chart-card', 'aria-labelledby': 'rate-title' },
    h('div', { class: 'card-head' }, h('div', {}, h('h2', { id: 'rate-title' }, 'What the firewall did'), subtitle), toggle),
    legend, scroller, tableView, live);

  const slot = () => PLOT_W / (view ? view.buckets.length : 1);
  const xOf = (index) => MARGIN.left + index * slot();

  function describe(bucket) {
    const parts = CATEGORIES.filter((c) => bucket.counts[c.id]).map((c) => `${formatCount(bucket.counts[c.id])} ${c.label.toLowerCase()}`);
    return `${formatTime(bucket.startMs, view.windowMinutes)}: ${parts.length ? parts.join(', ') : 'nothing'}`;
  }

  function showTooltip(index) {
    if (!view || index < 0 || index >= view.buckets.length) return;
    active = index;
    const bucket = view.buckets[index];
    svg.querySelectorAll('.col').forEach((col, i) => col.classList.toggle('active', i === index));
    clear(tooltip);
    tooltip.append(
      h('div', { class: 'tooltip-time' }, formatTime(bucket.startMs, view.windowMinutes), view.size > 1 ? ` (${describeBucket(view.size)})` : ''),
      ...CATEGORIES.map((c) => h('div', { class: 'tooltip-row' },
        h('span', { class: `key key-${c.id}`, 'aria-hidden': 'true' }),
        h('strong', {}, formatCount(bucket.counts[c.id])),
        h('span', { class: 'tooltip-label' }, c.label))),
      h('div', { class: 'tooltip-row tooltip-total' }, h('strong', {}, formatCount(bucket.total)), h('span', { class: 'tooltip-label' }, 'in all')),
    );
    const percent = ((MARGIN.left + (index + 0.5) * slot()) / W) * 100;
    tooltip.style.left = `${percent}%`;
    tooltip.dataset.align = percent > 70 ? 'end' : percent < 15 ? 'start' : 'middle'; // keep it inside the card
    tooltip.hidden = false;
    live.textContent = describe(bucket);
  }

  function hideTooltip() {
    active = -1;
    tooltip.hidden = true;
    svg.querySelectorAll('.col.active').forEach((col) => col.classList.remove('active'));
  }

  svg.addEventListener('keydown', (event) => {
    if (!view) return;
    const last = view.buckets.length - 1;
    const moves = { ArrowLeft: Math.max(0, (active < 0 ? last : active) - 1), ArrowRight: Math.min(last, (active < 0 ? last : active) + 1), Home: 0, End: last };
    if (event.key === 'Escape') { hideTooltip(); return; }
    if (event.key in moves) { event.preventDefault(); showTooltip(moves[event.key]); }
  });
  svg.addEventListener('blur', hideTooltip);
  frame.addEventListener('pointerleave', hideTooltip);

  function drawGrid(scale) {
    const group = s('g', { class: 'grid' });
    for (const tick of scale.ticks) {
      const y = MARGIN.top + PLOT_H - (tick / scale.max) * PLOT_H;
      group.append(
        s('line', { x1: MARGIN.left, x2: W - MARGIN.right, y1: y, y2: y, class: tick === 0 ? 'baseline' : 'gridline' }),
        s('text', { x: MARGIN.left - 8, y: y + 4, class: 'axis-label', 'text-anchor': 'end' }, formatCount(tick)),
      );
    }
    return group;
  }

  function drawAxisLabels(buckets, windowMinutes) {
    const group = s('g', { class: 'axis' });
    const count = Math.min(LABEL_COUNT, buckets.length);
    for (let i = 0; i < count; i += 1) {
      const index = count === 1 ? 0 : Math.round((i * (buckets.length - 1)) / (count - 1));
      const centre = xOf(index) + slot() / 2;
      const anchor = i === 0 ? 'start' : i === count - 1 ? 'end' : 'middle';
      const x = anchor === 'start' ? xOf(index) : anchor === 'end' ? xOf(index) + slot() : centre;
      group.append(s('text', { x, y: H - 8, class: 'axis-label', 'text-anchor': anchor }, formatTime(buckets[index].startMs, windowMinutes)));
    }
    return group;
  }

  function drawColumns(buckets, scale) {
    const group = s('g', { class: 'columns' });
    const width = Math.min(MAX_BAR, slot() * 0.7);
    buckets.forEach((bucket, index) => {
      const x = xOf(index) + (slot() - width) / 2;
      const col = s('g', { class: 'col' });
      const { segments } = stackSegments(bucket.counts, CHART_ORDER, scale.max, PLOT_H);
      for (const seg of segments) {
        const y = MARGIN.top + seg.y;
        col.append(seg.top
          ? s('path', { d: roundedTop(x, y, width, seg.height, 4), class: `seg seg-${seg.id}` })
          : s('rect', { x, y, width, height: seg.height, class: `seg seg-${seg.id}` }));
      }
      // The hit area is the whole slot, full height: nobody should have to aim at a 3px segment.
      col.append(s('rect', { x: xOf(index), y: MARGIN.top, width: slot(), height: PLOT_H, class: 'hit',
        onpointerenter: () => showTooltip(index), onpointermove: () => { if (active !== index) showTooltip(index); } }));
      group.append(col);
    });
    return group;
  }

  function drawLegend(buckets) {
    clear(legend);
    for (const c of CATEGORIES) {
      const total = buckets.reduce((sum, b) => sum + b.counts[c.id], 0);
      legend.append(h('li', { title: c.note },
        h('span', { class: `swatch swatch-${c.id}`, 'aria-hidden': 'true' }), h('span', { class: 'legend-label' }, c.label), h('strong', {}, formatCount(total))));
    }
  }

  function drawTable(buckets, windowMinutes) {
    clear(tableView);
    const rows = [...buckets].reverse().map((b) => h('tr', {},
      h('th', { scope: 'row' }, formatTime(b.startMs, windowMinutes)),
      ...CATEGORIES.map((c) => h('td', {}, formatCount(b.counts[c.id]))), h('td', {}, formatCount(b.total))));
    tableView.append(h('table', { class: 'data-table' },
      h('caption', { class: 'visually-hidden' }, 'Events per time bucket, newest first'),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Time'), ...CATEGORIES.map((c) => h('th', { scope: 'col' }, c.label)), h('th', { scope: 'col' }, 'Total'))),
      h('tbody', {}, rows)));
  }

  return {
    element,
    /** Keep the previous picture, dimmed, while new data loads (no skeleton, no jump). */
    setBusy: (busy) => element.classList.toggle('refreshing', busy),
    update(rows, windowMinutes, nowMs = Date.now()) {
      const { size, buckets } = bucketize(rows, windowMinutes, nowMs);
      const scale = niceScale(Math.max(...buckets.map((b) => b.total)));
      const previous = active;
      view = { buckets, size, windowMinutes };
      clear(svg);
      svg.setAttribute('aria-label', `Stacked columns of events per ${describeBucket(size)}. Use the arrow keys to read each column.`);
      svg.append(texturePatterns(), drawGrid(scale), drawColumns(buckets, scale), drawAxisLabels(buckets, windowMinutes));
      subtitle.textContent = `events per ${describeBucket(size)}, newest on the right`;
      drawLegend(buckets);
      drawTable(buckets, windowMinutes);
      if (previous >= 0 && document.activeElement === svg) showTooltip(previous); else hideTooltip();
    },
  };
}

/** Ranked horizontal bars, one hue: which rules fired most. The value sits at the tip of each bar. */
export function createRuleBars() {
  const list = h('ol', { class: 'rule-bars' });
  const empty = h('p', { class: 'empty' }, 'Nothing has fired in this window.');
  const element = h('section', { class: 'card', 'aria-labelledby': 'rules-title' }, h('h2', { id: 'rules-title' }, 'Rules that fired'), list, empty);

  return {
    element,
    update(rules) {
      clear(list);
      empty.hidden = rules.length > 0;
      const top = Math.max(1, ...rules.map((r) => r.n));
      for (const rule of rules) {
        const actions = Object.entries(rule.actions).map(([action, n]) => `${action} ${formatCount(n)}`).join(' · ');
        const fill = h('span', { class: 'bar-fill' });
        fill.style.width = `${Math.max(2, (rule.n / top) * 100)}%`;
        list.append(h('li', {},
          h('div', { class: 'bar-text' }, h('span', { class: 'bar-name' }, rule.rule), h('span', { class: 'bar-sub' }, actions)),
          h('div', { class: 'bar-line' }, h('span', { class: 'bar-track' }, fill), h('strong', { class: 'bar-value' }, formatCount(rule.n)))));
      }
    },
  };
}
