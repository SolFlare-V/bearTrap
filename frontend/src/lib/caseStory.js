// Pure logic for the Case File view: redaction, case number, deterministic narrative, recommendations.
// Plain ES module with no imports so Node can run it in tests. No LLM, no invented facts: every sentence is built
// from fields that exist in the data, and missing data is skipped or called out as missing.

export const REDACT_CHAR = '█';
// Fixed width on purpose: the bar must not reveal how long the secret was.
export const REDACT_RUN = REDACT_CHAR.repeat(8);

// Attacker text is untrusted and can be huge or adversarial. Every regex below uses bounded quantifiers, and the input
// is cut to MAX_INPUT characters before any regex runs, so redaction time stays small whatever the input.
// Limits (documented, not hidden): unicode homoglyphs (e.g. a Cyrillic 'a' inside "password") are not matched;
// zero-width characters are stripped before matching; `mysql -p Secret` (space after -p) is ambiguous and left alone.
export const MAX_INPUT = 2000;
const TRUNC_MARK = '...[truncated]';
const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/g;

// key names: a bounded prefix and suffix around a secret word ("DB_PASSWORD", "x-api-key"), `pass` (DBPASS, DB_PASS),
// and the bare segment `pw`. "bypass" is not a key.
const KEY_BODY =
  '(?:[A-Za-z0-9_.-]{0,24}(?:password|passwd|passphrase|pwd|secret|token|apikey|api[_-]?key|credential)[A-Za-z0-9_.-]{0,24}' +
  '|[A-Za-z0-9_.-]{0,24}(?<![Bb][Yy])pass(?![A-Za-z])[A-Za-z0-9_.-]{0,24}' +
  '|(?:[A-Za-z0-9]{1,12}[_.-]){0,3}pw)';
const VALUE_BODY = '("(?:[^"\\\\]|\\\\.){0,2100}"?|\'[^\']{0,2100}\'?|[^\\s]{1,2100})';
const JSON_KEY_BODY =
  '(?:[A-Za-z0-9_.-]{0,24}(?:password|passwd|passphrase|pwd|secret|token|apikey|api[_-]?key|credential|authorization)[A-Za-z0-9_.-]{0,24}' +
  '|[A-Za-z0-9_.-]{0,24}(?<![Bb][Yy])pass(?![A-Za-z])[A-Za-z0-9_.-]{0,24}|pw)';
// JSON values: a bare value (number, true) stops at , } ] so the closing bracket survives.
const JSON_VALUE_BODY = '("(?:[^"\\\\]|\\\\.){0,2100}"?|\'[^\']{0,2100}\'?|[^\\s,}\\]]{1,2100})';
const JSON_KV_RE = new RegExp(`(["']${JSON_KEY_BODY}["']\\s{0,3}:\\s{0,3})${JSON_VALUE_BODY}`, 'gi');
const KV_RE = new RegExp(`(?<![A-Za-z0-9_./-])(${KEY_BODY})(\\s{0,3}[=:]\\s{0,3})${VALUE_BODY}`, 'gi');
const AUTH_HEADER_RE = /(\bauthorization["']?\s{0,3}[:=]\s{0,3}["']?(?:(?:Bearer|Basic|Token|Digest)\s{1,8})?)([^\s"',;]{1,2100})/gi;
const BEARER_RE = /(\bBearer\s{1,8})([A-Za-z0-9._~+/=-]{1,2100})/gi;
const FLAG_RE = /(--(?:password|passwd|token|secret|api-key)\s{1,8})(?!-)(\S{1,2100})/gi;
const SSHPASS_RE = /(\bsshpass\s{1,8}-p\s{1,8})('[^']{0,2100}'?|"[^"]{0,2100}"?|\S{1,2100})/gi;
const MYSQL_P_RE = /(^|\s)(-p)('[^']{0,2100}'?|"[^"]{0,2100}"?|\S{1,2100})/g;
const MYSQL_CMD_RE = /\b(?:mysql|mysqldump|mysqladmin|mariadb)\b/i;
const REDIS_A_RE = /(\bredis-cli\b[^\n]{0,200}?\s-a\s{1,8})('[^']{0,2100}'?|"[^"]{0,2100}"?|\S{1,2100})/gi;
const USER_PW_RE = /((?:^|\s)(?:-u|--user)(?:=|\s{1,4}))([^\s:]{1,64}:)(\S{1,2100})/g;
const SMB_RE = /(\s-U\s{0,4}[^\s%]{1,64}%)(\S{1,2100})/g;
const CHPASSWD_RE = /(["']?[A-Za-z0-9._-]{1,32}:)([^\s"'|]{1,2100})(["']?\s{0,3}\|\s{0,3}(?:sudo\s{1,4})?chpasswd)/g;
const URL_CRED_RE = /(\b[A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/[^\s:@/]{1,64}:)([^\s@/]{1,2100})(@)/g;
const KNOWN_TOKEN_RE = /\b(?:AKIA[0-9A-Z]{16}|(?:sk|ghp|gho|xox[bp])[-_][A-Za-z0-9_-]{16,512})\b/g;
const LONG_TOKEN_RE = /(?<![A-Za-z0-9_./-])[A-Za-z0-9_-]{32,2100}(?![A-Za-z0-9_./-])/g;

function looksRandom(tok) {
  if (/^[0-9a-f]+$/i.test(tok)) return false; // plain hex is a hash (an indicator), not a secret
  return /[A-Za-z]/.test(tok) && /[0-9]/.test(tok);
}

/** Cut to MAX_INPUT characters with a visible marker. Idempotent. */
export function capText(str, max = MAX_INPUT) {
  const s = str == null ? '' : String(str);
  return s.length > max ? `${s.slice(0, max)}${TRUNC_MARK}` : s;
}

/** Replace secret-looking values in free text with a fixed-width run of full blocks. Idempotent. */
export function redactText(str) {
  if (str == null) return '';
  let s = capText(String(str)).replace(ZERO_WIDTH_RE, '');

  // The portal login event: "POST /api/v1/auth/login user=<u> pass=<password>". The password can hold any
  // character, so everything after the first " pass=" is redacted.
  if (s.includes('auth/login')) {
    const i = s.indexOf(' pass=');
    if (i >= 0) s = `${s.slice(0, i + 6)}${REDACT_RUN}`;
  }

  s = s.replace(URL_CRED_RE, (_m, a, _v, c) => `${a}${REDACT_RUN}${c}`);
  s = s.replace(AUTH_HEADER_RE, (_m, a) => `${a}${REDACT_RUN}`);
  s = s.replace(JSON_KV_RE, (_m, a) => `${a}${REDACT_RUN}`);
  s = s.replace(SSHPASS_RE, (_m, a) => `${a}${REDACT_RUN}`);
  s = s.replace(FLAG_RE, (_m, a) => `${a}${REDACT_RUN}`);
  s = s.replace(KV_RE, (_m, k, sep) => `${k}${sep}${REDACT_RUN}`);
  s = s.replace(BEARER_RE, (m, a, tok) =>
    tok.length >= 16 || /[0-9]/.test(tok) || tok.startsWith(REDACT_CHAR) ? `${a}${REDACT_RUN}` : m,
  );
  if (s.includes('redis-cli')) s = s.replace(REDIS_A_RE, (_m, a) => `${a}${REDACT_RUN}`);
  s = s.replace(USER_PW_RE, (_m, a, u) => `${a}${u}${REDACT_RUN}`);
  s = s.replace(SMB_RE, (_m, a) => `${a}${REDACT_RUN}`);
  if (s.includes('chpasswd')) s = s.replace(CHPASSWD_RE, (_m, a, _v, c) => `${a}${REDACT_RUN}${c}`);
  if (MYSQL_CMD_RE.test(s)) s = s.replace(MYSQL_P_RE, (_m, pre, flag) => `${pre}${flag}${REDACT_RUN}`);
  s = s.replace(KNOWN_TOKEN_RE, REDACT_RUN);
  s = s.replace(LONG_TOKEN_RE, (tok) => (looksRandom(tok) ? REDACT_RUN : tok));
  // collapse any redaction that ended up adjacent to another into one bar
  return s.replace(new RegExp(`${REDACT_CHAR}{9,}`, 'g'), REDACT_RUN);
}

/** Split text into [{ text, redacted }] so a view can draw each redacted run as a bar. */
export function splitRedacted(str) {
  const s = str == null ? '' : String(str);
  const out = [];
  const re = new RegExp(`${REDACT_CHAR}+`, 'g');
  let last = 0;
  let m;
  while ((m = re.exec(s))) {
    if (m.index > last) out.push({ text: s.slice(last, m.index), redacted: false });
    out.push({ text: m[0], redacted: true });
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push({ text: s.slice(last), redacted: false });
  return out;
}

/** Redact one replay event (input and response; a login attempt's password part too). */
export function redactEvent(ev) {
  if (!ev || typeof ev !== 'object') return ev;
  const out = { ...ev };
  if (typeof out.input === 'string') {
    let input = out.input;
    if (out.type === 'LOGIN_ATTEMPT' && !input.includes(' pass=') && !input.includes('auth/login')) {
      // legacy "user:password" form: everything after the FIRST colon is the password
      const i = input.indexOf(':');
      if (i >= 0) input = `${input.slice(0, Math.min(i, 200))}:${REDACT_RUN}`;
    }
    out.input = redactText(input);
  }
  if (typeof out.response === 'string') out.response = redactText(out.response);
  return out;
}

const SECRET_KEYS = new RegExp(
  '^(?:[A-Za-z0-9_.-]{0,24}(?:secret|password|passwd|passphrase|pwd|token|apikey|api[_-]?key|credential|authorization|private[_-]?key)[A-Za-z0-9_.-]{0,24}' +
    '|pw|pass|key|value|auth|cookie)$',
  'i',
);

/** Redact every string in a JSON-like structure (used for the evidence download). */
export function redactDeep(val, key, depth = 0) {
  if (key && SECRET_KEYS.test(key) && val != null && val !== '') return REDACT_RUN; // whatever the value's type
  if (typeof val === 'string') return redactText(val);
  if (depth > 20) return val && typeof val === 'object' ? '[nested too deep]' : val;
  if (Array.isArray(val)) return val.map((v) => redactDeep(v, undefined, depth + 1));
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = redactDeep(v, k, depth + 1);
    return out;
  }
  return val;
}

/** BT-<year of started_at>-<first 6 hex chars of the id, upper-case>. */
export function caseNumber(session) {
  const d = session?.started_at ? new Date(session.started_at) : null;
  const year = d && !Number.isNaN(d.getTime()) ? String(d.getUTCFullYear()).padStart(4, '0') : '0000';
  const hex = String(session?.id || '').replace(/[^0-9a-f]/gi, '').slice(0, 6).toUpperCase().padEnd(6, '0');
  return `BT-${year}-${hex}`;
}

export function summarizeDuration(ms) {
  if (ms == null || !Number.isFinite(Number(ms)) || Number(ms) < 0) return 'unknown';
  const total = Math.round(Number(ms) / 1000);
  if (total < 1) return Number(ms) > 0 ? 'under 1 second' : '0 seconds';
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h} h ${String(m).padStart(2, '0')} min`;
  if (m > 0) return s ? `${m} min ${s} s` : `${m} min`;
  return `${s} s`;
}

/** "2026-12-04 10:15:03 UTC", or '' when the value is not a date. */
export function fmtUtc(iso) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '';
  return `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

export function sessionDurationMs(session) {
  const a = session?.started_at ? new Date(session.started_at).getTime() : NaN;
  const end = session?.ended_at || session?.last_active_at;
  const b = end ? new Date(end).getTime() : NaN;
  return Number.isFinite(a) && Number.isFinite(b) && b >= a ? b - a : null;
}

export function dwellMs(events) {
  return (events || []).reduce((n, e) => n + (Number.isFinite(Number(e?.delay_ms)) ? Math.max(0, Number(e.delay_ms)) : 0), 0);
}

const SURFACE = { TERMINAL: 'terminal (fake shell)', ADMIN_PORTAL: 'admin portal', PORTAL: 'admin portal' };
export function surfaceLabel(surface) {
  if (!surface) return 'unknown surface';
  return SURFACE[String(surface).toUpperCase()] || String(surface).toLowerCase().replace(/_/g, ' ');
}

const KIND = {
  LOGIN_ATTEMPT: 'Login attempt',
  HTTP_PROBE: 'HTTP probe',
  SHELL_CMD: 'Shell command',
  FILE_DOWNLOAD: 'File download',
  CRED_USE: 'Credential use',
  PERSISTENCE: 'Persistence',
  CANARY_HIT: 'Canary tripped',
  LLM_PROBING: 'Model probe blocked',
  AI_AGENT: 'AI agent suspected',
};
export function kindLabel(type) {
  if (!type) return 'Event';
  const k = String(type).toUpperCase();
  if (KIND[k]) return KIND[k];
  const t = String(type).toLowerCase().replace(/_/g, ' ');
  return t.charAt(0).toUpperCase() + t.slice(1);
}

export function actorLabel(actor) {
  if (actor === 'AUTOMATED_BOT') return 'automated bot';
  if (actor === 'HUMAN_OPERATOR') return 'human operator';
  return 'unclassified actor';
}

export function truncate(str, n = 140) {
  const s = str == null ? '' : String(str).replace(/\s+/g, ' ').trim();
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
// Malformed API data must never crash a view or print "[object Object]": keep only scalar fields of plain objects.
const scalar = (v) => v == null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
export function sc(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return {};
  const r = {};
  for (const k of Object.keys(o)) r[k] = scalar(o[k]) ? o[k] : undefined;
  return r;
}
export const arr = (x) => (Array.isArray(x) ? x.filter((v) => v && typeof v === 'object' && !Array.isArray(v)).slice(0, 20000).map(sc) : []);

function sortEvents(events) {
  return arr(events)
    .slice()
    .sort((a, b) => {
      const ta = new Date(a?.created_at).getTime();
      const tb = new Date(b?.created_at).getTime();
      if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
      return (a?.id ?? 0) - (b?.id ?? 0);
    });
}
export { sortEvents };

function joinList(items) {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

function quote(s) {
  return `“${s}”`;
}

function mitreFrom(mitre, events) {
  const list = arr(mitre).filter((t) => t && t.id);
  if (list.length) return list.map((t) => ({ id: t.id, name: t.name || '', count: Number(t.count) || 0 }));
  const map = new Map();
  for (const e of arr(events)) {
    if (!e?.mitre_id) continue;
    const cur = map.get(e.mitre_id) || { id: e.mitre_id, name: e.mitre_name || '', count: 0 };
    cur.count += 1;
    map.set(e.mitre_id, cur);
  }
  return [...map.values()].sort((a, b) => b.count - a.count);
}

/** Plain-English story of the session, as paragraphs. Built only from the supplied facts. */
export function buildNarrative({ session, profile: profileIn, verdict, milestones, events, canaries, rules, mitre } = {}) {
  const s = sc(session);
  const profile = profileIn && typeof profileIn === 'object' ? sc(profileIn) : null;
  const evs = sortEvents(events);
  const ms = arr(milestones).slice().sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
  const cans = arr(canaries);
  const rls = arr(rules);
  const techniques = mitreFrom(mitre, evs);
  const out = [];

  // 1. who and when
  const parts = [];
  const when = fmtUtc(s.started_at);
  const who = s.ip ? `a visitor from ${s.ip}` : 'a visitor (address not recorded)';
  parts.push(`${when ? `At ${when}, ` : ''}${when ? who : who.charAt(0).toUpperCase() + who.slice(1)} reached the ${surfaceLabel(s.surface)}.`);
  if (s.user_agent) parts.push(`The client identified itself as ${quote(truncate(redactText(s.user_agent), 90))}.`);
  const dur = sessionDurationMs(s);
  if (dur != null) parts.push(`Activity lasted ${summarizeDuration(dur)}.`);
  if (Number(s.visits) > 1) parts.push(`This was visit number ${s.visits} from the same source.`);
  out.push(parts.join(' '));

  // 2. classification
  const conf = Number(profile?.confidence);
  const actorKnown = profile?.actor && profile.actor !== 'UNKNOWN';
  if (profile && (actorKnown || profile.reason)) {
    let t = actorKnown
      ? `The behaviour profiler rates this visitor as a ${actorLabel(profile.actor)}${Number.isFinite(conf) ? ` with ${conf}% confidence` : ''}`
      : 'The behaviour profiler could not classify this visitor yet';
    if (profile.reason) t += ` (${String(profile.reason).replace(/\.$/, '')})`;
    t += '. This is a heuristic based on timing and typing patterns, not proof.';
    out.push(t);
  }

  // 3. what they did
  if (evs.length === 0) {
    out.push('No events have been recorded for this session, so there is nothing further to report.');
  } else {
    const counts = {};
    for (const e of evs) counts[e.type || 'EVENT'] = (counts[e.type || 'EVENT'] || 0) + 1;
    const mix = Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([k, n]) => `${n} ${kindLabel(k).toLowerCase()}${n === 1 ? '' : 's'}`);
    let t = `${plural(evs.length, 'event')} were recorded: ${joinList(mix)}${Object.keys(counts).length > 4 ? ' and other activity' : ''}.`;
    const withInput = evs.filter((e) => e.input);
    if (withInput.length) {
      const first = withInput[0];
      const last = withInput[withInput.length - 1];
      t += ` The first input was ${quote(truncate(redactText(first.input), 80))}`;
      if (withInput.length > 1) t += ` and the last was ${quote(truncate(redactText(last.input), 80))}`;
      t += '.';
    }
    if (techniques.length) {
      const top = techniques.slice(0, 3).map((x) => `${x.id}${x.name ? ` ${x.name}` : ''}`);
      t += ` Events map to ${plural(techniques.length, 'MITRE ATT&CK technique')}, most often ${joinList(top)}.`;
    }
    const dw = dwellMs(evs);
    if (dw > 0) t += ` Deliberate response delays held the visitor for about ${summarizeDuration(dw)} in total.`;
    if (Number(s.depth) > 0) t += ` The deepest point reached scored ${s.depth} on the depth scale.`;
    out.push(t);
  }

  // 4. key moments
  if (ms.length) {
    const pts = ms.reduce((n, m) => n + (Number(m.points) || 0), 0);
    const list = ms.slice(0, 5).map((m) => (m.detail ? `${humanKind(m.kind)} (${truncate(redactText(m.detail), 60)})` : humanKind(m.kind)));
    out.push(
      `${plural(ms.length, 'key moment')} ${ms.length === 1 ? 'was' : 'were'} logged, worth ${plural(pts, 'point')} in total: ${joinList(list)}${ms.length > 5 ? `, and ${ms.length - 5} more` : ''}.`,
    );
  } else if (evs.length > 0) {
    out.push('No key moments (escalation milestones) were logged.');
  }

  // 5. canaries
  if (cans.length) {
    const fired = cans.filter((c) => c.triggered);
    if (fired.length) {
      const names = fired.map((c) => canaryName(c));
      out.push(
        `${plural(fired.length, 'planted canary')} fired: ${joinList(names)}. A canary firing means the planted item was used, so treat that item as exposed.`,
      );
    } else {
      out.push(`${plural(cans.length, 'canary')} ${cans.length === 1 ? 'was' : 'were'} placed for this session; none has fired.`);
    }
  }

  // 6. outcome
  const resp = [];
  if (s.blocked) resp.push(`The source address${s.ip ? ` ${s.ip}` : ''} was blocked.`);
  if (s.end_reason) resp.push(`The session ended (${String(s.end_reason).toLowerCase().replace(/_/g, ' ')}).`);
  else if (!s.blocked) resp.push('The session has not been ended.');
  if (rls.length) {
    const byStatus = {};
    for (const r of rls) byStatus[(r.status || 'UNKNOWN').toLowerCase()] = (byStatus[(r.status || 'UNKNOWN').toLowerCase()] || 0) + 1;
    resp.push(`${plural(rls.length, 'defence rule')} ${rls.length === 1 ? 'was' : 'were'} generated (${Object.entries(byStatus).map(([k, n]) => `${n} ${k}`).join(', ')}).`);
  }
  const v = typeof verdict === 'string' && verdict ? verdict : typeof s.verdict === 'string' ? s.verdict : '';
  if (v) resp.push(`Current verdict: ${String(v).toUpperCase()}.`);
  out.push(resp.join(' '));

  if (evs.length > 0 && evs.length < 4 && ms.length === 0) {
    out.push('Very little was recorded, so this story is thin. Read it as an early signal and not a conclusion.');
  }
  return out;
}

function humanKind(k) {
  const t = String(k || 'milestone').toLowerCase().replace(/_/g, ' ');
  return t;
}

export function canaryName(c) {
  const where = c.placement || '';
  const name = c.filename || '';
  if (name && where && name !== where) return `${name} at ${where}`;
  return name || where || 'unnamed canary';
}

const HOST_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

/** IPv4 hosts the attacker typed (other than the attacker's own address), in order of first appearance. */
export function hostsReached(events, ownIp) {
  const seen = [];
  for (const e of sortEvents(events).slice(0, 5000)) {
    const text = redactText(e.input || '');
    for (const h of text.match(HOST_RE) || []) {
      if (h !== ownIp && !seen.includes(h) && h.split('.').every((o) => Number(o) <= 255)) seen.push(h);
    }
  }
  return seen;
}

/** Credential names (never values): canary credentials, login usernames, -U/-u/--user arguments. */
export function credentialNames(events, canaries) {
  const names = [];
  const add = (n) => {
    const v = String(n || '').trim();
    if (v && !v.includes(REDACT_CHAR) && v.length <= 64 && !names.includes(v)) names.push(v);
  };
  for (const c of arr(canaries)) if (/cred/i.test(c.kind || '')) add(c.filename);
  for (const e of sortEvents(events).slice(0, 5000)) {
    const inp = String(e.input || '').slice(0, MAX_INPUT);
    if (e.type === 'LOGIN_ATTEMPT') {
      const m = inp.match(/^([A-Za-z0-9._@-]{1,64}):/);
      if (m) add(m[1]);
    } else if (e.type === 'CRED_USE') {
      const m = inp.match(/(?:\s-U\s*|\s-u\s*|--user(?:name)?[=\s])([A-Za-z0-9._@-]+)/);
      if (m) add(m[1]);
    }
  }
  return names;
}

/** Template guidance derived from the data. References only items that exist. */
export function buildRecommendations({ session, verdict, milestones, events, canaries, rules } = {}) {
  const s = sc(session);
  const evs = sortEvents(events);
  const out = [];

  for (const c of arr(canaries).filter((x) => x.triggered)) {
    if (/cred/i.test(c.kind || '')) {
      out.push(`Rotate the credential named ${c.filename || canaryName(c)}${c.placement ? ` (planted at ${c.placement})` : ''}; the canary shows it was used.`);
    } else {
      out.push(`Review where ${canaryName(c)} was opened or sent; the canary shows it left the trap.`);
    }
  }
  const creds = credentialNames(evs, []).filter((n) => !arr(canaries).some((c) => c.triggered && c.filename === n));
  if (creds.length) out.push(`Check for use of the account${creds.length > 1 ? 's' : ''} ${joinList(creds.slice(0, 4))} elsewhere, and reset ${creds.length > 1 ? 'them' : 'it'} if real.`);

  const hosts = hostsReached(evs, s.ip);
  if (hosts.length) out.push(`Review logs on the host${hosts.length > 1 ? 's' : ''} the visitor named: ${hosts.slice(0, 5).join(', ')}.`);

  const persisted =
    evs.some((e) => e.type === 'PERSISTENCE') || arr(milestones).some((m) => /persist/i.test(m.kind || ''));
  if (persisted) out.push('Look for persistence attempts (new accounts, scheduled jobs, keys) on any real system this actor could have reached.');

  for (const r of arr(rules)) {
    const st = String(r.status || '').toUpperCase();
    if (st === 'PENDING') out.push(`Approve or reject pending rule #${r.id}${r.attack ? ` (${r.attack})` : ''}.`);
    else if (st === 'FAILED') out.push(`Investigate failed rule #${r.id}${r.attack ? ` (${r.attack})` : ''} and re-apply it by hand if needed.`);
  }

  const v = String(typeof verdict === 'string' && verdict ? verdict : typeof s.verdict === 'string' ? s.verdict : '').toUpperCase();
  if (s.ip && !s.blocked && v === 'MALICIOUS') out.push(`Consider blocking ${s.ip} at the perimeter; it has not been blocked.`);
  if (s.blocked) out.push('Confirm the block on this address is in force at the perimeter firewall.');

  if (out.length === 0) out.push('The recorded data does not point to a specific follow-up. Keep the session under watch.');
  return out;
}
