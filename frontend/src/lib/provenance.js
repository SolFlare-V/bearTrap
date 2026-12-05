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
