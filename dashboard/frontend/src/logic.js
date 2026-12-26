// Pure logic for the monitor: no DOM, so it can be tested with `node --test`.

const MINUTE = 60_000;

// What the firewall did, in the fixed order the chart stacks them (and colours them: series 1 to 4).
export const CATEGORIES = [
  { id: 'blocked', label: 'Blocked', actions: ['blocked', 'response-blocked'], note: 'stopped by a rule, the model or Exit Guard' },
  { id: 'throttled', label: 'Throttled', actions: ['throttled'], note: 'over the rate limit' },
  { id: 'decoyed', label: 'Sent to decoy', actions: ['decoyed'], note: 'answered with fake data' },
  { id: 'logged', label: 'Logged only', actions: ['shadow-block', 'unusual', 'decoy-unavailable'], note: 'recorded, request forwarded' },
];
// The strongest evidence the Gate records. It is shown on its own, not stacked: a trap hit comes with a decoy row.
export const CONFIRMED_ACTIONS = ['trap-hit', 'honeytoken-used'];
export const CHART_ORDER = CATEGORIES.map((c) => c.id);

export const WINDOWS = [
  { id: '15m', minutes: 15, label: '15 min' },
  { id: '1h', minutes: 60, label: '1 hour' },
  { id: '6h', minutes: 360, label: '6 hours' },
  { id: '24h', minutes: 1440, label: '24 hours' },
  { id: '7d', minutes: 10080, label: '7 days' },
];

export function categoryOf(action) {
  if (CONFIRMED_ACTIONS.includes(action)) return 'confirmed';
  const found = CATEGORIES.find((c) => c.actions.includes(action));
  return found ? found.id : 'logged'; // an action this UI has never heard of is still worth showing
}

/** Totals per category from the stats' `by_action` rows. */
export function summarize(byAction) {
  const totals = { blocked: 0, throttled: 0, decoyed: 0, logged: 0, confirmed: 0 };
  for (const row of byAction) totals[categoryOf(row.action)] += row.n;
  return totals;
}

// Bucket sizes people would pick themselves: "3 hours" reads, "168 minutes" does not.
export const BUCKET_SIZES = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440];
export const bucketMinutesFor = (windowMinutes, maxBuckets = 60) => {
  const needed = Math.ceil(windowMinutes / maxBuckets);
  return BUCKET_SIZES.find((size) => size >= needed) || BUCKET_SIZES.at(-1);
};

export function describeBucket(minutes) {
  if (minutes === 1) return 'minute';
  if (minutes % 60 === 0) return minutes === 60 ? 'hour' : `${minutes / 60} hours`;
  return `${minutes} minutes`;
}

/**
 * Group the server's per-minute rows into at most ~60 evenly spaced buckets ending now, with empty buckets
 * present (a quiet minute is a zero, not a gap). Bucket edges sit on multiples of their size since the epoch.
 */
export function bucketize(rows, windowMinutes, nowMs) {
  const size = bucketMinutesFor(windowMinutes);
  const count = Math.ceil(windowMinutes / size) + 1; // one more, for the partial bucket the window starts in
  const nowMinute = Math.floor(nowMs / MINUTE);
  const lastStart = nowMinute - (nowMinute % size);
  const firstStart = lastStart - (count - 1) * size;
  const buckets = Array.from({ length: count }, (_, i) => ({
    startMs: (firstStart + i * size) * MINUTE,
    counts: { blocked: 0, throttled: 0, decoyed: 0, logged: 0, confirmed: 0 },
  }));
  for (const row of rows) {
    const minute = Math.floor(Date.parse(`${row.minute}:00Z`) / MINUTE);
    const index = Math.floor((minute - firstStart) / size);
    if (Number.isNaN(minute) || index < 0 || index >= count) continue;
    buckets[index].counts[categoryOf(row.action)] += row.n;
  }
  for (const bucket of buckets) {
    bucket.total = CHART_ORDER.reduce((sum, id) => sum + bucket.counts[id], 0); // the stacked height: not "confirmed"
  }
  return { size, buckets };
}

/** A round axis maximum and its ticks (whole numbers: these are counts). */
export function niceScale(max, target = 4) {
  if (!(max > 0)) return { max: 1, ticks: [0, 1] };
  const rough = max / target;
  const power = 10 ** Math.floor(Math.log10(rough));
  const fraction = rough / power;
  const step = Math.max(1, (fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10) * power);
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let value = 0; value <= top + step / 2; value += step) ticks.push(value);
  return { max: top, ticks };
}

/** Full numbers under 10,000, compact above (one style per axis is the caller's job). */
export function formatCount(n) {
  if (n < 10_000) return Math.round(n).toLocaleString('en-US');
  const unit = n >= 1_000_000 ? [1_000_000, 'M'] : [1000, 'K'];
  const value = n / unit[0];
  return `${value >= 100 ? Math.round(value) : Number(value.toFixed(1))}${unit[1]}`;
}

/**
 * Where each segment of one stacked column goes, in pixels from the top of the plot. The lowest segment sits flush
 * on the baseline; each one above is separated from the one below by `gap` of empty space (never a stroke). A
 * segment is never thinner than `minHeight`, so a single event stays visible. `top` marks the segment whose end
 * is rounded.
 */
export function stackSegments(counts, order, scaleMax, plotHeight, { gap = 2, minHeight = 2 } = {}) {
  const entries = order.filter((id) => counts[id]).map((id) => ({
    id, count: counts[id], full: Math.max(minHeight, (counts[id] / scaleMax) * plotHeight),
  }));
  // Lifting a tiny segment to the minimum height must not push the column above the axis: the tallest pays for it.
  const exact = (entries.reduce((sum, e) => sum + e.count, 0) / scaleMax) * plotHeight;
  const excess = entries.reduce((sum, e) => sum + e.full, 0) - exact;
  if (excess > 0 && entries.length) {
    const tallest = entries.reduce((a, b) => (b.full > a.full ? b : a));
    tallest.full = Math.max(minHeight, tallest.full - excess);
  }
  const segments = [];
  let used = 0;
  for (const { id, count, full } of entries) {
    const visible = segments.length && full - gap >= 1 ? full - gap : full;
    segments.push({ id, count, y: plotHeight - used - full, height: visible, top: false });
    used += full;
  }
  if (segments.length) segments[segments.length - 1].top = true;
  return { segments, height: used };
}

/** Merge the (rule, action) rows into one row per rule, biggest first. */
export function mergeRules(rows, limit = 10) {
  const byRule = new Map();
  for (const { rule, action, n } of rows) {
    const entry = byRule.get(rule) || { rule, n: 0, actions: {} };
    entry.n += n;
    entry.actions[action] = (entry.actions[action] || 0) + n;
    byRule.set(rule, entry);
  }
  return [...byRule.values()].sort((a, b) => b.n - a.n || a.rule.localeCompare(b.rule)).slice(0, limit);
}

export function formatTime(ms, windowMinutes, timeZone) {
  const options = windowMinutes > 1440
    ? { weekday: 'short', hour: '2-digit', minute: '2-digit', hour12: false, timeZone }
    : { hour: '2-digit', minute: '2-digit', hour12: false, timeZone };
  return new Intl.DateTimeFormat(undefined, options).format(new Date(ms));
}

export function clockTime(iso, timeZone) {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return '';
  return new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false, timeZone }).format(new Date(ms));
}

/** "path?query" cut to `limit` characters (the full text stays in the row's detail). */
export function describeRequest(row, limit = 110) {
  const text = row.query ? `${row.path}?${row.query}` : row.path;
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

export const scoreText = (score) => (typeof score === 'number' ? score.toFixed(2) : '–');

export const LEVELS = {
  calm: { label: 'Calm', icon: '●', tone: 'good' },
  alert: { label: 'Alert', icon: '▲', tone: 'warning' },
  critical: { label: 'Critical', icon: '■', tone: 'critical' },
  unknown: { label: 'Unknown', icon: '◌', tone: 'neutral' },
};
export const levelInfo = (level) => LEVELS[level] || LEVELS.unknown;

// --- "mark as normal" ---------------------------------------------------------------------------------------------

/** Only a row the Brain flagged carries a pattern the Gate can be told to let through (the server decides; this hides the button). */
export const canExempt = (row) => Number(row.exemptable) === 1;

/** How long an exemption has left, in its two largest units: "6 d 23 h", "3 h 10 min", "45 min", "under a minute". */
export function timeLeft(seconds) {
  if (!(seconds > 0)) return 'expired';
  if (seconds < 60) return 'under a minute';
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days) return hours ? `${days} d ${hours} h` : `${days} d`;
  if (hours) return minutes ? `${hours} h ${minutes} min` : `${hours} h`;
  return `${minutes} min`;
}

/** The lengths offered: a day, the default and the longest the server allows, each once, shortest first. */
export function lengthChoices(defaultDays, maxDays) {
  return [...new Set([1, defaultDays, maxDays])].filter((n) => Number.isInteger(n) && n >= 1 && n <= maxDays).sort((a, b) => a - b);
}

export const dayLabel = (days) => `${days} day${days === 1 ? '' : 's'}`;

/** What one exemption in the list says it covers. An entry whose stored text is damaged is still listed, so it can be revoked. */
export const describeExemption = (entry) => (entry.damaged ? 'unreadable entry' : `${entry.method} ${entry.path}`);
