// Plain Node test for frontend/src/lib/provenance.js:  node scripts/tests/ui_provenance.test.mjs
import assert from 'node:assert/strict';
import { provenance, isPrivateIp, isSimulatedIp, honeynetGraph, HONEYNET_NODES, HONEYNET_LABEL } from '../../frontend/src/lib/provenance.js';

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

t('honeynet graph: no hops draws nothing', () => {
  const g = honeynetGraph([], []);
  assert.equal(g.hops, 0);
  assert.equal(g.nodes.length, HONEYNET_NODES.length);
  assert.ok(g.nodes.every((n) => n.emulated === true && !n.reached));
  assert.equal(HONEYNET_LABEL, 'Simulated honeynet (emulated hosts)');
});
t('honeynet graph: one edge per hop from the provenance chain', () => {
  const chain = [
    { step: 'entry' },
    { step: 'hop', node: 'app-02', from: 'prod-fin-srv-01' },
    { step: 'hop', node: 'db-admin', from: 'app-02' },
  ];
  const g = honeynetGraph(chain, []);
  assert.deepEqual(g.edges.map((e) => e.id), ['prod-fin-srv-01>app-02', 'app-02>db-admin']);
  assert.deepEqual(g.nodes.filter((n) => n.reached).map((n) => n.id), ['prod-fin-srv-01', 'app-02', 'db-admin']);
});
t('honeynet graph: milestones are the fallback, old psql detail maps to db-admin, unknown names are ignored', () => {
  const g = honeynetGraph(null, [
    { kind: 'HOST_REACHED', detail: 'db:10.24.8.14' },
    { kind: 'HOST_REACHED', detail: 'backup-01' },
    { kind: 'HOST_REACHED', detail: 'evil-host' },
    { kind: 'CRED_USED', detail: 'app-02' },
  ]);
  assert.deepEqual(g.edges.map((e) => e.to), ['db-admin', 'backup-01']);
  assert.equal(g.hops, 2);
});
t('honeynet graph: bad input does not crash', () => {
  assert.equal(honeynetGraph('x', 5).hops, 0);
  assert.equal(honeynetGraph([null, { step: 'hop', node: 'nope' }], [null]).hops, 0);
});

console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
