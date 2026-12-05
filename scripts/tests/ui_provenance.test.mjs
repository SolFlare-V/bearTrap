// Plain Node test for frontend/src/lib/provenance.js:  node scripts/tests/ui_provenance.test.mjs
import assert from 'node:assert/strict';
import { provenance, isPrivateIp, isSimulatedIp } from '../../frontend/src/lib/provenance.js';

let pass = 0;
let fail = 0;
function t(name, fn) {
  try { fn(); pass++; console.log('PASS', name); } catch (e) { fail++; console.log('FAIL', name, '-', e.message); }
}

t('private addresses are recognised', () => {
  for (const ip of ['10.1.2.3', '192.168.0.9', '172.20.0.4', '127.0.0.1', null]) assert.equal(isPrivateIp(ip), true);
  assert.equal(isPrivateIp('93.184.216.34'), false);
});
t('public address is not called proof of identity', () => {
  const p = provenance({ ip: '93.184.216.34', actor: 'AUTOMATED_BOT' });
  assert.match(p.origin[0], /not proof of who sent it/);
  assert.ok(p.origin.some((l) => /script/.test(l)));
});
t('documentation-range addresses are labelled simulated', () => {
  for (const ip of ['192.0.2.77', '198.51.100.23', '203.0.113.58']) {
    assert.equal(isSimulatedIp(ip), true);
    assert.match(provenance({ ip }).origin[0], /simulated/);
  }
  assert.equal(isSimulatedIp('93.184.216.34'), false);
});
t('private address is labelled as local or demo', () => {
  assert.match(provenance({ ip: '10.0.0.5' }).origin[0], /private or local/);
});
t('unused bait is reported as not used', () => {
  const p = provenance({ ip: '1.1.1.1' }, [{ kind: 'FILE', filename: 'a.html', triggered: false }]);
  assert.equal(p.trace[0].tone, 'info');
  assert.match(p.trace[0].text, /not been used/);
});
t('bait used from a different public address flags the hop', () => {
  const p = provenance({ ip: '93.184.216.34' }, [{ kind: 'URL', placement: 'readme', triggered: true, hit_count: 2, hit_ip: '8.8.4.4' }]);
  assert.equal(p.trace[0].tone, 'bad');
  assert.match(p.trace[0].text, /different address/);
  assert.match(p.trace[0].text, /2 times/);
});
t('bait used from the same address makes no hop claim', () => {
  const p = provenance({ ip: '93.184.216.34' }, [{ kind: 'FILE', filename: 'x', triggered: true, hit_count: 1, hit_ip: '93.184.216.34' }]);
  assert.doesNotMatch(p.trace[0].text, /different address/);
});
t('credential use advises rotation', () => {
  const p = provenance({ ip: '93.184.216.34' }, [{ kind: 'CREDENTIAL', placement: 'svc_payroll', triggered: true, hit_count: 1, hit_ip: '93.184.216.34' }]);
  assert.match(p.trace[0].text, /rotated/);
});
t('AI_AGENT event sets the agent flag', () => {
  assert.equal(provenance({}, [], [{ type: 'AI_AGENT' }]).agent, true);
  assert.equal(provenance({}, [], [{ type: 'SHELL_CMD' }]).agent, false);
});
t('no data gives empty output, no crash', () => {
  const p = provenance(null);
  assert.deepEqual(p.origin, []);
  assert.deepEqual(p.trace, []);
});

console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
