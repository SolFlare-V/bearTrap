// Pure helpers for the demo / insight widgets. No React, no imports (Node can test it). Every input may be missing or malformed.

const isObj = (v) => v != null && typeof v === 'object' && !Array.isArray(v);
const arr = (v) => (Array.isArray(v) ? v : []);
const s = (v, n = 200) => (v == null ? '' : String(v)).slice(0, n);
const num = (v) => {
  if (v == null || v === '' || typeof v === 'boolean') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

/** The score as a whole number 0..100, or null. */
export function clampScore(v) {
  const n = num(v);
  return n == null ? null : Math.max(0, Math.min(100, Math.round(n)));
}

/** Intent badge + one-line verdict from the session's `intent`; null when the backend did not send one. */
export function intentView(intent) {
  if (!isObj(intent)) return null;
  const label = s(intent.label, 60);
  const verdict = s(intent.verdict, 160);
  if (!label && !verdict) return null;
  const score = clampScore(intent.score);
  const tone = score == null ? 'neutral' : score >= 70 ? 'high' : score >= 40 ? 'mid' : 'low';
  const reasons = arr(intent.reasons).map((r) => s(r, 160)).filter(Boolean).slice(0, 6);
  const line = [label ? `Intent: ${label}` : '', score != null ? `${score}/100` : '', verdict].filter(Boolean).join(' - ');
  return { label, score, verdict, tone, reasons, line };
}

/** A sentence about earlier sessions that look like this one, or ''. */
export function returningNote(matches) {
  const list = arr(matches).filter((m) => isObj(m) && m.session_id != null);
  if (list.length === 0) return '';
  const best = list.slice().sort((a, b) => (num(b.similarity) ?? 0) - (num(a.similarity) ?? 0))[0];
  const sim = num(best.similarity);
  let pct = null;
  if (sim != null) pct = Math.round(sim <= 1 ? sim * 100 : sim);
  const more = list.length > 1 ? ` (and ${list.length - 1} more)` : '';
  return `Looks like a returning attacker: ${pct != null ? `${pct}% similar to ` : 'similar to '}session ${s(best.session_id, 40)}${more}.`;
}

/**
 * Chain of graph node ids from the entry to `targetId`, walking the edges backwards over reached nodes only.
 * `edges` is buildAttackPath().edges. Returns [] when the target is missing or unreached.
 */
export function originChainIds(nodes, edges, targetId) {
  const byId = Object.fromEntries(arr(nodes).map((n) => [n.id, n]));
  const target = byId[targetId];
  if (!target || !target.reached) return [];
  const chain = [targetId];
  const seen = new Set(chain);
  let cur = targetId;
  for (let i = 0; i < 20; i++) {
    const parents = arr(edges).filter((e) => e.to === cur && byId[e.from]?.reached && !seen.has(e.from));
    if (parents.length === 0) break;
    parents.sort((a, b) => (byId[a.from].order ?? 0) - (byId[b.from].order ?? 0));
    cur = parents[0].from;
    seen.add(cur);
    chain.unshift(cur);
  }
  return chain;
}

/** Steps to show as text for the origin trace: backend provenance_chain when present, else the graph chain. */
export function originSteps(provenanceChain, nodes, chainIds) {
  const fromApi = arr(provenanceChain)
    .filter(isObj)
    .map((p) => ({ label: s(p.label || p.step, 80), detail: s(p.detail, 200) }))
    .filter((p) => p.label);
  if (fromApi.length) return fromApi;
  const byId = Object.fromEntries(arr(nodes).map((n) => [n.id, n]));
  return arr(chainIds).map((id) => ({ label: s(byId[id]?.label, 80), detail: s(byId[id]?.title, 200) })).filter((p) => p.label);
}

export function originText(steps) {
  const list = arr(steps);
  if (list.length === 0) return '';
  return `Origin trace, entry to target: ${list.map((p, i) => `${i + 1}. ${p.label}${p.detail ? ` (${p.detail})` : ''}`).join('; ')}.`;
}

export function statusLabel(code) {
  const n = num(code);
  if (n == null) return 'No result';
  if (n >= 200 && n < 300) return `${n} Allowed`;
  if (n === 403) return '403 Blocked';
  if (n === 429) return '429 Rate limited';
  if (n >= 400 && n < 500) return `${n} Blocked`;
  if (n >= 500) return `${n} Server error`;
  return `${n}`;
}

/** 'verified' defence_activity payloads -> cards, newest first, de-duplicated by rule id + status pair. */
export function beforeAfterCards(payloads) {
  const out = [];
  const seen = new Set();
  for (const p of arr(payloads)) {
    if (!isObj(p)) continue;
    const rule = isObj(p.rule) ? p.rule : {};
    const before = num(p.before);
    const after = num(p.after);
    if (before == null && after == null) continue;
    const key = `${rule.id ?? ''}:${before}:${after}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      ruleId: rule.id ?? null,
      attack: s(rule.attack, 60) || 'Attack',
      before,
      after,
      beforeLabel: statusLabel(before),
      afterLabel: statusLabel(after),
      blocked: after != null && after >= 400 && (before == null || before < 400),
      message: s(p.message, 240),
    });
  }
  return out;
}

/** Reality gauge: clamp score, defensive checks. */
export function realityView(r) {
  if (!isObj(r)) return null;
  const score = clampScore(r.score);
  if (score == null) return null;
  return {
    score,
    level: score >= 80 ? 'high' : score >= 50 ? 'mid' : 'low',
    note: s(r.note, 400),
    checks: arr(r.checks).filter(isObj).map((c) => ({ name: s(c.name, 80), passed: Boolean(c.passed), detail: s(c.detail, 200) })).slice(0, 20),
  };
}

/** Effort-cost tile: attacker minutes and a USD range with the assumptions that produced it. */
export function effortView(e) {
  if (!isObj(e)) return null;
  const minutes = num(e.attacker_minutes);
  const low = num(e.est_cost_usd_low);
  const high = num(e.est_cost_usd_high);
  if (minutes == null && low == null && high == null) return null;
  const money = (n) => (n == null ? '?' : `$${n >= 100 ? Math.round(n) : n.toFixed(2).replace(/\.00$/, '')}`);
  return {
    minutes: minutes == null ? null : Math.round(minutes * 10) / 10,
    range: low == null && high == null ? '' : low === high ? money(low) : `${money(low)} to ${money(high)}`,
    assumptions: arr(e.assumptions).map((a) => s(a, 200)).filter(Boolean).slice(0, 8),
  };
}

/** Mask nothing, just trim and refuse empty/oversized honeytoken input. */
export function cleanToken(v) {
  const t = s(v, 400).trim();
  return t.length >= 3 && t.length <= 300 ? t : '';
}
