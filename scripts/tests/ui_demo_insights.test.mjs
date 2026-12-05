// Plain Node test for frontend/src/lib/demoInsights.js:  node scripts/tests/ui_demo_insights.test.mjs
import assert from 'node:assert/strict';
import {
  clampScore, intentView, returningNote, originChainIds, originSteps, originText,
  statusLabel, beforeAfterCards, realityView, effortView, cleanToken,
} from '../../frontend/src/lib/demoInsights.js';

let fail = 0;
function t(name, fn) {
  try { fn(); console.log('PASS', name); } catch (e) { fail++; console.log('FAIL', name, '-', e.message); }
}

t('clampScore bounds and rejects junk', () => {
  assert.equal(clampScore(140), 100);
  assert.equal(clampScore(-3), 0);
  assert.equal(clampScore('x'), null);
  assert.equal(clampScore(null), null);
});
t('intentView handles missing and present', () => {
  assert.equal(intentView(undefined), null);
  assert.equal(intentView({}), null);
  const v = intentView({ label: 'Data theft', score: 82, verdict: 'Going for the payroll', reasons: ['a', 'b'] });
  assert.equal(v.tone, 'high');
  assert.match(v.line, /Data theft/);
  assert.equal(v.reasons.length, 2);
});
t('returningNote picks best match', () => {
  assert.equal(returningNote(undefined), '');
  assert.match(returningNote([{ session_id: 'a', similarity: 0.5 }, { session_id: 'b', similarity: 0.91 }]), /91% similar to session b \(and 1 more\)/);
});
const nodes = [
  { id: 'login', order: 1, reached: true, label: 'Login bypass', title: 't1' },
  { id: 'backup', order: 2, reached: true, label: 'Backups found', title: 't2' },
  { id: 'cred', order: 3, reached: true, label: 'Credentials', title: 't3' },
  { id: 'credused', order: 6, reached: true, label: 'Creds used', title: 't6' },
  { id: 'host', order: 7, reached: false, label: 'Host', title: 't7' },
];
const edges = [
  { from: 'login', to: 'backup' }, { from: 'backup', to: 'cred' },
  { from: 'cred', to: 'credused' }, { from: 'credused', to: 'host' },
];
t('originChainIds walks entry to target', () => {
  assert.deepEqual(originChainIds(nodes, edges, 'credused'), ['login', 'backup', 'cred', 'credused']);
  assert.deepEqual(originChainIds(nodes, edges, 'host'), []);
  assert.deepEqual(originChainIds(nodes, edges, 'nope'), []);
});
t('originSteps prefers provenance_chain, falls back to graph', () => {
  const api = originSteps([{ step: 1, label: 'Entered', detail: 'SQLi' }], nodes, ['login']);
  assert.equal(api[0].label, 'Entered');
  const fb = originSteps(undefined, nodes, ['login', 'backup']);
  assert.equal(fb.length, 2);
  assert.match(originText(fb), /1\. Login bypass/);
  assert.equal(originText([]), '');
});
t('statusLabel', () => {
  assert.equal(statusLabel(200), '200 Allowed');
  assert.equal(statusLabel(403), '403 Blocked');
  assert.equal(statusLabel(null), 'No result');
});
t('beforeAfterCards dedupes and marks blocked', () => {
  const c = beforeAfterCards([
    { rule: { id: 4, attack: 'SQLi' }, before: 200, after: 403, message: 'm' },
    { rule: { id: 4, attack: 'SQLi' }, before: 200, after: 403 },
    { rule: { id: 5 } },
    null,
  ]);
  assert.equal(c.length, 1);
  assert.equal(c[0].blocked, true);
  assert.equal(c[0].afterLabel, '403 Blocked');
});
t('realityView and effortView are defensive', () => {
  assert.equal(realityView(null), null);
  assert.equal(realityView({ score: 'x' }), null);
  const r = realityView({ score: 91, checks: [{ name: 'n', passed: 1 }, 5], note: 'ok' });
  assert.equal(r.level, 'high');
  assert.equal(r.checks.length, 1);
  assert.equal(effortView({}), null);
  const e = effortView({ attacker_minutes: 12.34, est_cost_usd_low: 5, est_cost_usd_high: 20.5, assumptions: ['x'] });
  assert.equal(e.range, '$5 to $20.50');
  assert.equal(e.assumptions.length, 1);
});
t('cleanToken', () => {
  assert.equal(cleanToken('  ab '), '');
  assert.equal(cleanToken(' 4111-0000-9999 '), '4111-0000-9999');
});
if (fail) process.exit(1);
