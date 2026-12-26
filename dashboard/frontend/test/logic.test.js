import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BUCKET_SIZES, CATEGORIES, CHART_ORDER, bucketMinutesFor, bucketize, describeBucket, categoryOf, clockTime, describeRequest, formatCount,
  canExempt, dayLabel, describeExemption, formatTime, lengthChoices, levelInfo, mergeRules, niceScale, scoreText, stackSegments, summarize,
  timeLeft,
} from '../src/logic.js';

test('every action the Gate records lands in the right category', () => {
  const expected = {
    blocked: 'blocked', 'response-blocked': 'blocked', throttled: 'throttled', decoyed: 'decoyed',
    'shadow-block': 'logged', unusual: 'logged', 'decoy-unavailable': 'logged',
    'trap-hit': 'confirmed', 'honeytoken-used': 'confirmed',
  };
  for (const [action, category] of Object.entries(expected)) assert.equal(categoryOf(action), category, action);
});

test('an action the UI has never heard of is shown as logged, not dropped', () => {
  assert.equal(categoryOf('something-new'), 'logged');
  assert.equal(categoryOf(''), 'logged');
});

test('categories are fixed in order, with no repeated action', () => {
  assert.deepEqual(CHART_ORDER, ['blocked', 'throttled', 'decoyed', 'logged']);
  const all = CATEGORIES.flatMap((c) => c.actions);
  assert.equal(new Set(all).size, all.length);
});

test('summarize adds the actions up per category', () => {
  const totals = summarize([{ action: 'blocked', n: 5 }, { action: 'response-blocked', n: 2 }, { action: 'trap-hit', n: 1 }, { action: 'x', n: 4 }]);
  assert.deepEqual(totals, { blocked: 7, throttled: 0, decoyed: 0, logged: 4, confirmed: 1 });
});

test('bucket size keeps the chart near 60 columns for every window', () => {
  assert.deepEqual([15, 60, 360, 1440, 10080].map((w) => bucketMinutesFor(w)), [1, 1, 10, 30, 180]);
  for (const w of [15, 60, 360, 1440, 10080]) {
    const { buckets } = bucketize([], w, Date.parse('2030-01-01T12:34:56Z'));
    assert.ok(buckets.length >= 2 && buckets.length <= 62, `${w}: ${buckets.length}`);
  }
});

test('buckets are evenly spaced, end on the current bucket, and start empty', () => {
  const now = Date.parse('2030-01-01T12:34:56Z');
  const { size, buckets } = bucketize([], 360, now);
  assert.equal(size, 10);
  for (let i = 1; i < buckets.length; i += 1) assert.equal(buckets[i].startMs - buckets[i - 1].startMs, 10 * 60_000);
  const last = buckets.at(-1);
  assert.ok(last.startMs <= now && now < last.startMs + 10 * 60_000);
  assert.ok(buckets.every((b) => b.total === 0));
});

test('rows land in the bucket for their minute, summed per category', () => {
  const now = Date.parse('2030-01-01T12:34:56Z');
  const rows = [
    { minute: '2030-01-01T12:34', action: 'blocked', n: 3 },
    { minute: '2030-01-01T12:34', action: 'response-blocked', n: 1 },
    { minute: '2030-01-01T12:33', action: 'throttled', n: 2 },
    { minute: '2030-01-01T12:34', action: 'trap-hit', n: 1 },
  ];
  const { buckets } = bucketize(rows, 15, now);
  const last = buckets.at(-1);
  assert.equal(last.counts.blocked, 4);
  assert.equal(last.counts.confirmed, 1);
  assert.equal(last.total, 4, 'confirmed events are not part of the stack');
  assert.equal(buckets.at(-2).counts.throttled, 2);
});

test('rows outside the window or with a broken minute are ignored, not crashed on', () => {
  const now = Date.parse('2030-01-01T12:34:56Z');
  const { buckets } = bucketize([
    { minute: '2029-12-01T00:00', action: 'blocked', n: 9 }, { minute: 'garbage', action: 'blocked', n: 9 },
    { minute: '2031-01-01T00:00', action: 'blocked', n: 9 },
  ], 60, now);
  assert.ok(buckets.every((b) => b.total === 0));
});

test('no row of the window is lost, including the first partial bucket', () => {
  const now = Date.parse('2030-01-01T12:34:56Z');
  const rows = [];
  for (let m = 0; m < 360; m += 1) rows.push({ minute: new Date(now - m * 60_000).toISOString().slice(0, 16), action: 'blocked', n: 1 });
  const { buckets } = bucketize(rows, 360, now);
  assert.equal(buckets.reduce((s, b) => s + b.total, 0), 360);
});

test('axis scales are round whole numbers that reach the data', () => {
  for (const max of [1, 3, 7, 12, 99, 101, 640, 5000, 123456]) {
    const { max: top, ticks } = niceScale(max);
    assert.ok(top >= max, `${max} -> ${top}`);
    assert.equal(ticks[0], 0);
    assert.equal(ticks.at(-1), top);
    assert.ok(ticks.every(Number.isInteger), JSON.stringify(ticks));
    assert.ok(ticks.length >= 2 && ticks.length <= 7, JSON.stringify(ticks));
  }
  assert.deepEqual(niceScale(0), { max: 1, ticks: [0, 1] });
  assert.deepEqual(niceScale(-5), { max: 1, ticks: [0, 1] });
  assert.deepEqual(niceScale(NaN), { max: 1, ticks: [0, 1] });
});

test('counts are written in full under 10,000 and compact above', () => {
  assert.deepEqual([0, 7, 999, 1000, 9999].map(formatCount), ['0', '7', '999', '1,000', '9,999']);
  assert.deepEqual([10000, 12900, 100000, 1500000].map(formatCount), ['10K', '12.9K', '100K', '1.5M']);
});

test('a stacked column sits on the baseline and separates segments by a gap, not a stroke', () => {
  const { segments, height } = stackSegments({ blocked: 10, throttled: 10, decoyed: 0, logged: 10 }, CHART_ORDER, 40, 120);
  assert.deepEqual(segments.map((s) => s.id), ['blocked', 'throttled', 'logged']);
  assert.equal(segments[0].y + segments[0].height, 120, 'the first segment ends exactly on the baseline');
  assert.equal(segments[0].height, 30);
  assert.equal(segments[1].height, 28, 'a 2px gap sits under every segment above the first');
  assert.equal(segments[1].y + segments[1].height + 2, segments[0].y);
  assert.equal(height, 90);
  assert.deepEqual(segments.map((s) => s.top), [false, false, true]);
});

test('a single event stays visible however tall the chart is', () => {
  const { segments, height } = stackSegments({ blocked: 1, throttled: 1000 }, CHART_ORDER, 1001, 100); // the axis reaches the total
  assert.ok(segments[0].height >= 2 && segments[1].height > 90);
  assert.ok(segments.every((s) => s.y >= 0 && s.y + s.height <= 100.0001), JSON.stringify(segments));
  assert.ok(height <= 100.0001, 'lifting the tiny segment must not push the column above the axis');
});

test('an empty column has no segments', () => {
  assert.deepEqual(stackSegments({}, CHART_ORDER, 10, 100), { segments: [], height: 0 });
});

test('segments never overlap and stay inside the plot', () => {
  for (const counts of [{ blocked: 7, throttled: 3, decoyed: 5, logged: 1 }, { blocked: 1, throttled: 1, decoyed: 1, logged: 1 }]) {
    const { segments } = stackSegments(counts, CHART_ORDER, 20, 160);
    segments.forEach((s, i) => {
      assert.ok(s.y >= 0 && s.y + s.height <= 160.0001);
      if (i) assert.ok(s.y + s.height <= segments[i - 1].y + 0.0001, 'above the one below it');
    });
  }
});

test('rules are merged across actions and ranked', () => {
  const merged = mergeRules([
    { rule: 'xss', action: 'blocked', n: 3 }, { rule: 'rate', action: 'throttled', n: 9 },
    { rule: 'xss', action: 'shadow-block', n: 4 }, { rule: 'a', action: 'blocked', n: 7 },
  ], 2);
  assert.deepEqual(merged.map((r) => [r.rule, r.n]), [['rate', 9], ['a', 7]].length ? [['rate', 9], ['a', 7]] : []);
  assert.deepEqual(mergeRules([{ rule: 'xss', action: 'blocked', n: 3 }, { rule: 'xss', action: 'shadow-block', n: 4 }])[0].actions, { blocked: 3, 'shadow-block': 4 });
});

test('ties between rules are ordered by name so the list does not jump around', () => {
  assert.deepEqual(mergeRules([{ rule: 'b', action: 'x', n: 1 }, { rule: 'a', action: 'x', n: 1 }]).map((r) => r.rule), ['a', 'b']);
});

test('times are shown in the zone asked for', () => {
  const ms = Date.parse('2030-01-01T23:05:09Z');
  assert.match(formatTime(ms, 60, 'UTC'), /23:05/);
  assert.match(formatTime(ms, 10080, 'UTC'), /23:05/);
  assert.match(clockTime('2030-01-01T23:05:09+00:00', 'UTC'), /23:05:09/);
  assert.equal(clockTime('not a time'), '');
});

test('long requests are cut, short ones are not, and the query is joined with a question mark', () => {
  assert.equal(describeRequest({ path: '/a', query: 'q=1' }), '/a?q=1');
  assert.equal(describeRequest({ path: '/a', query: '' }), '/a');
  const cut = describeRequest({ path: '/', query: 'x'.repeat(500) }, 50);
  assert.equal(cut.length, 50);
  assert.ok(cut.endsWith('…'));
});

test('scores and awareness levels have a safe fallback', () => {
  assert.equal(scoreText(0.934), '0.93');
  assert.equal(scoreText(null), '–');
  assert.equal(scoreText(undefined), '–');
  assert.deepEqual(['calm', 'alert', 'critical', 'unknown'].map((l) => levelInfo(l).label), ['Calm', 'Alert', 'Critical', 'Unknown']);
  assert.equal(levelInfo('<script>').label, 'Unknown');
  const icons = ['calm', 'alert', 'critical'].map((l) => levelInfo(l).icon);
  assert.equal(new Set(icons).size, 3, 'each level has its own icon: colour is never the only cue');
});

test('bucket sizes are ones a person would choose, and never leave more than ~60 columns', () => {
  for (const window of [5, 15, 60, 90, 360, 1440, 4320, 10080, 20000]) {
    const size = bucketMinutesFor(window);
    assert.ok(BUCKET_SIZES.includes(size), `${window} -> ${size}`);
    assert.ok(window / size <= 60 || size === BUCKET_SIZES.at(-1), `${window} -> ${size}`);
  }
});

test('bucket sizes are described in whole, natural units', () => {
  assert.deepEqual([1, 5, 30, 60, 180, 1440].map(describeBucket), ['minute', '5 minutes', '30 minutes', 'hour', '3 hours', '24 hours']);
});

// --- "mark as normal" ---

test('only a row the Brain flagged offers the button', () => {
  assert.equal(canExempt({ exemptable: 1 }), true);
  assert.equal(canExempt({ exemptable: '1' }), true);
  for (const row of [{ exemptable: 0 }, { exemptable: null }, {}, { exemptable: undefined }]) assert.equal(canExempt(row), false);
});

test('time left reads in the two largest units', () => {
  assert.equal(timeLeft(7 * 86_400), '7 d');
  assert.equal(timeLeft(6 * 86_400 + 23 * 3600 + 59 * 60), '6 d 23 h');
  assert.equal(timeLeft(3 * 3600 + 10 * 60 + 5), '3 h 10 min');
  assert.equal(timeLeft(2 * 3600), '2 h');
  assert.equal(timeLeft(45 * 60 + 30), '45 min');
  assert.equal(timeLeft(59), 'under a minute');
  assert.equal(timeLeft(1), 'under a minute');
});

test('nothing left, or nonsense, reads as expired', () => {
  for (const value of [0, -5, NaN, undefined, null, 'soon']) assert.equal(timeLeft(value), 'expired', String(value));
});

test('the lengths offered are a day, the default and the maximum, once each, within the limit', () => {
  assert.deepEqual(lengthChoices(7, 30), [1, 7, 30]);
  assert.deepEqual(lengthChoices(1, 30), [1, 30]);
  assert.deepEqual(lengthChoices(7, 7), [1, 7]);
  assert.deepEqual(lengthChoices(7, 3), [1, 3]); // a default above the maximum is not offered
  assert.deepEqual(lengthChoices(7, 1), [1]);
  assert.deepEqual(lengthChoices(7.5, 30), [1, 30]); // whole days only
  assert.deepEqual(lengthChoices(undefined, undefined), []);
});

test('day labels and exemption descriptions', () => {
  assert.equal(dayLabel(1), '1 day');
  assert.equal(dayLabel(7), '7 days');
  assert.equal(describeExemption({ method: 'GET', path: '/rest/products/search' }), 'GET /rest/products/search');
  assert.equal(describeExemption({ damaged: true }), 'unreadable entry');
});
