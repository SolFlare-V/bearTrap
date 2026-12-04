// Plain Node test for frontend/src/lib/dashboardState.js:  node scripts/tests/ui_dashboard_state.test.mjs
import assert from 'node:assert/strict';
import { stripAnsi } from '../../frontend/src/lib/ansi.js';
import { formatRelativeTime, normalizeEventsPayload, normalizeSessionsPayload, sortSessionsDesc } from '../../frontend/src/lib/dashboardState.js';

let pass = 0;
const t = (name, fn) => {
  fn();
  pass += 1;
  console.log('ok  ', name);
};

t('relative time handles empty and bad input', () => {
  assert.equal(formatRelativeTime(null), '—');
  assert.equal(formatRelativeTime('not a date'), '—');
});
t('relative time buckets', () => {
  const ago = (s) => new Date(Date.now() - s * 1000).toISOString();
  assert.equal(formatRelativeTime(ago(1)), 'just now');
  assert.equal(formatRelativeTime(ago(30)), '30s ago');
  assert.equal(formatRelativeTime(ago(120)), '2m ago');
  assert.equal(formatRelativeTime(ago(7200)), '2h ago');
  assert.equal(formatRelativeTime(ago(172800)), '2d ago');
});
t('payload normalisers accept arrays, wrapped objects and junk', () => {
  assert.deepEqual(normalizeSessionsPayload([1]), [1]);
  assert.deepEqual(normalizeSessionsPayload({ sessions: [2] }), [2]);
  assert.deepEqual(normalizeSessionsPayload(null), []);
  assert.deepEqual(normalizeEventsPayload({ events: [3] }), [3]);
  assert.deepEqual(normalizeEventsPayload('x'), []);
});
t('sessions sort newest first and are capped', () => {
  const list = [{ id: 'a', started_at: '2026-01-01' }, { id: 'b', last_active_at: '2026-02-01' }];
  assert.deepEqual(sortSessionsDesc(list).map((s) => s.id), ['b', 'a']);
  const many = Array.from({ length: 600 }, (_, i) => ({ id: String(i), started_at: new Date(i * 1000).toISOString() }));
  assert.equal(sortSessionsDesc(many).length, 500);
});
t('ansi codes are stripped from shell output', () => {
  assert.equal(stripAnsi('[01;34mconfigs[0m file'), 'configs file');
  assert.equal(stripAnsi(']0;titletext'), 'text');
  assert.equal(stripAnsi(null), '');
});

console.log(`${pass} passed, 0 failed`);
