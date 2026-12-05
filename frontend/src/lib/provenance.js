// Origin and honeytoken trace for one session. Plain ES module (no imports) so Node can test it.
// Every line is built from records the dashboard already holds. An address is where a request came from, not who sent it,
// and the text says so.

const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fc|fd)/i;

// Addresses reserved for documentation (RFC 5737): only the guided demo uses them, so anything from them is simulated.
export const isSimulatedIp = (ip) => /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(String(ip || ''));

export const isPrivateIp = (ip) => !ip || PRIVATE.test(String(ip));

const KIND_NAME = { FILE: 'bait file', URL: 'bait link', CREDENTIAL: 'planted credential' };

/**
 * @param {object} session   { ip, started_at, surface, actor }
 * @param {Array}  canaries  [{ kind, placement, filename, triggered, hit_count, hit_ip, hit_at }]
 * @param {Array}  events    session events (any order); used for the user agent and the AI-agent tag
 * @returns {{ origin: string[], trace: {text: string, tone: 'bad'|'info'}[], agent: boolean }}
 */
export function provenance(session, canaries = [], events = []) {
  const s = session || {};
  const origin = [];
  if (s.ip) {
    origin.push(
      isSimulatedIp(s.ip)
        ? `Connected from ${s.ip}, a documentation address used only by the guided demo: this session is simulated.`
        : isPrivateIp(s.ip)
        ? `Connected from ${s.ip}, a private or local address (a demo or internal source).`
        : `Connected from ${s.ip}. This is the address the request came from, not proof of who sent it.`,
    );
  }
  if (s.started_at) origin.push(`First seen ${new Date(s.started_at).toLocaleString()}.`);
  if (s.actor === 'AUTOMATED_BOT') origin.push('Behaves like a script (see the profile for the reason).');
  else if (s.actor === 'HUMAN_OPERATOR') origin.push('Behaves like a person at a keyboard (see the profile for the reason).');

  const trace = [];
  for (const c of canaries) {
    const name = KIND_NAME[c.kind] || 'bait';
    const label = c.placement || c.filename || name;
    if (!c.triggered) {
      trace.push({ text: `The ${name} ${label} was planted and has not been used.`, tone: 'info' });
      continue;
    }
    const times = c.hit_count > 1 ? `${c.hit_count} times` : 'once';
    let text = `The ${name} ${label} was used ${times}${c.hit_ip ? ` from ${c.hit_ip}` : ''}.`;
    if (c.hit_ip && s.ip && c.hit_ip !== s.ip && !isPrivateIp(c.hit_ip)) {
      text += ` That is a different address from the session (${s.ip}): the stolen item left this session, so another machine or a proxy is involved.`;
    } else if (c.kind === 'CREDENTIAL') {
      text += ' A real account that shares this password should be rotated.';
    }
    trace.push({ text, tone: 'bad' });
  }

  const agent = events.some((e) => e && e.type === 'AI_AGENT');
  return { origin, trace, agent };
}

// ---- simulated honeynet ---------------------------------------------------------------------------------------------
// The shell can "ssh" to a few emulated neighbour hosts (backend/middleware/honeynet.py). Nothing here is a real machine.
export const HONEYNET_LABEL = 'Simulated honeynet (emulated hosts)';
export const HONEYNET_NODES = [
  { id: 'prod-fin-srv-01', ip: '10.24.8.12', entry: true },
  { id: 'app-02', ip: '10.24.8.13', entry: false },
  { id: 'db-admin', ip: '10.24.8.14', entry: false },
  { id: 'backup-01', ip: '10.24.8.30', entry: false },
];
const NODE_IDS = new Set(HONEYNET_NODES.map((n) => n.id));
const ENTRY = HONEYNET_NODES[0].id;

/** Node id named by a HOST_REACHED milestone detail: "app-02", or the older psql form "db:10.24.8.14". */
function nodeFromDetail(detail) {
  const d = String(detail || '').trim().toLowerCase();
  if (NODE_IDS.has(d)) return d;
  const ip = d.startsWith('db:') ? d.slice(3) : d;
  return HONEYNET_NODES.find((n) => !n.entry && n.ip === ip)?.id ?? null;
}

/**
 * One graph node per honeynode and one edge per hop, from the backend provenance chain (steps with step === 'hop' and
 * node/from) with HOST_REACHED milestones as a fallback. Every node is emulated.
 * @returns {{ label: string, nodes: {id: string, ip: string, entry: boolean, reached: boolean, emulated: true}[],
 *             edges: {id: string, from: string, to: string}[], hops: number }}
 */
export function honeynetGraph(chain = [], milestones = []) {
  const edges = [];
  const add = (from, to) => {
    if (!NODE_IDS.has(from) || !NODE_IDS.has(to) || from === to) return;
    const id = `${from}>${to}`;
    if (!edges.some((e) => e.id === id)) edges.push({ id, from, to });
  };
  for (const s of Array.isArray(chain) ? chain : []) {
    if (s && s.step === 'hop') add(String(s.from || ENTRY), String(s.node || ''));
  }
  for (const m of Array.isArray(milestones) ? milestones : []) {
    if (m && String(m.kind || '').toUpperCase() === 'HOST_REACHED') {
      const to = nodeFromDetail(m.detail);
      if (to && !edges.some((e) => e.to === to)) add(ENTRY, to);
    }
  }
  const reached = new Set(edges.flatMap((e) => [e.from, e.to]));
  const nodes = HONEYNET_NODES.map((n) => ({ ...n, reached: n.entry ? edges.length > 0 : reached.has(n.id), emulated: true }));
  return { label: HONEYNET_LABEL, nodes, edges, hops: edges.length };
}
