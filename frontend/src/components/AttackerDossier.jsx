import React, { useCallback, useEffect, useState } from 'react';
import { Ban, FilePlus2, OctagonX, Shield, UserCheck } from 'lucide-react';
import { provenance } from '@/lib/provenance.js';
import { intentView, returningNote } from '@/lib/demoInsights.js';
import IntentBadge from '@/components/IntentBadge.jsx';
import HoneytokenLookup from '@/components/HoneytokenLookup.jsx';

const FETCH_OPTS = { credentials: 'same-origin' };

const VERDICT_STYLE = {
  MALICIOUS: 'bg-fill-bot text-strip-ink',
  SUSPICIOUS: 'bg-fill-amber text-strip-ink',
  BENIGN: 'bg-fill-ok text-strip-ink',
};

/**
 * Full attacker dossier: profiler confidence, MITRE ATT&CK summary, canaries,
 * persistent world visits, and defender actions (drop breadcrumb, end session, block IP).
 */
export default function AttackerDossier({ session, onUnauthorized, onActionComplete, onOpenSession }) {
  const [dossier, setDossier] = useState(null);
  const [loading, setLoading] = useState(false);
  const [bcKind, setBcKind] = useState('credential');
  const [bcPath, setBcPath] = useState('');
  const [statusMsg, setStatusMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [events, setEvents] = useState([]);

  const loadDossier = useCallback(async () => {
    if (!session?.id) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/sessions/${session.id}`, FETCH_OPTS);
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      if (res.ok) {
        setDossier(await res.json());
      }
      const evRes = await fetch(`/api/events?session_id=${session.id}&limit=200`, FETCH_OPTS);
      if (evRes.ok) {
        const ev = await evRes.json().catch(() => null);
        setEvents(Array.isArray(ev?.events) ? ev.events : []);
      }
    } finally {
      setLoading(false);
    }
  }, [session?.id, onUnauthorized]);

  useEffect(() => {
    loadDossier();
  }, [loadDossier, session?.event_count, session?.depth, session?.blocked, session?.end_reason]);

  if (!session) {
    return (
      <div className="flex flex-1 items-center justify-center bg-deck-800 p-8 text-cloud-2">
        Select a session strip on the left to inspect its dossier.
      </div>
    );
  }

  const profile = dossier?.profile || { actor: session.actor || 'UNKNOWN', confidence: 0, reason: '' };
  const mitre = dossier?.mitre_summary || [];
  const canaries = dossier?.canaries || [];
  const world = dossier?.world || { visits: session.visits || 1, custom_files: 0 };
  const verdict = dossier?.verdict || session.verdict || 'SUSPICIOUS';
  const liveSession = dossier?.session || session;
  const prov = provenance(liveSession, canaries, events);
  const intent = intentView(dossier?.intent);
  const returning = returningNote(dossier?.returning_match);

  const handleBreadcrumb = async (e) => {
    e.preventDefault();
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/sessions/${session.id}/breadcrumb`, {
        ...FETCH_OPTS,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kind: bcKind, path: bcPath.trim() || null }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setStatusMsg({ ok: true, text: `Breadcrumb planted at ${data.path}` });
        setBcPath('');
        await loadDossier();
        onActionComplete?.();
      } else {
        setStatusMsg({ ok: false, text: data.detail || 'Could not plant breadcrumb' });
      }
    } finally {
      setBusy(false);
    }
  };

  const handleEndSession = async (block) => {
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/sessions/${session.id}/end`, {
        ...FETCH_OPTS,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ block }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setStatusMsg({ ok: true, text: `Session ended (verdict: ${data.verdict})` });
        await loadDossier();
        onActionComplete?.();
      } else {
        setStatusMsg({ ok: false, text: data.detail || 'Failed to end session' });
      }
    } finally {
      setBusy(false);
    }
  };

  const handleBlockIp = async () => {
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/sessions/${session.id}/block`, {
        ...FETCH_OPTS,
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setStatusMsg({ ok: true, text: data.detail || 'Session & IP blocked' });
        await loadDossier();
        onActionComplete?.();
      } else {
        setStatusMsg({ ok: false, text: data.detail || 'Block failed' });
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto bg-deck-800 p-5">
      {statusMsg && (
        <div
          role="status"
          className={`rounded border px-4 py-2.5 text-[15px] font-medium ${
            statusMsg.ok
              ? 'border-sig-ok/50 bg-sig-ok/15 text-sig-ok'
              : 'border-sig-bot/50 bg-sig-bot/15 text-sig-bot'
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      {(intent || returning) && (
        <section aria-label="Verdict and intent" className="rounded border border-deck-600 bg-deck-900/80 px-4 py-3">
          {intent && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <IntentBadge intent={intent} />
              {intent.verdict && <p className="text-[15.5px] font-medium text-hi">{intent.verdict}</p>}
            </div>
          )}
          {intent && intent.reasons.length > 0 && (
            <ul className="mt-1.5 list-disc space-y-0.5 pl-5 text-[14px] text-cloud-2">
              {intent.reasons.map((r) => <li key={r}>{r}</li>)}
            </ul>
          )}
          {returning && <p className="mt-1.5 text-[14.5px] font-medium text-sig-amber">{returning}</p>}
        </section>
      )}

      {/* Top profile & verdict summary */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 text-[14px] font-medium text-cloud-3">
              <UserCheck className="h-4 w-4" aria-hidden="true" />
              Behavioural profile
            </span>
            <span className={`rounded-sm px-2 py-0.5 text-[13px] font-bold ${VERDICT_STYLE[verdict] || 'bg-deck-600 text-cloud'}`}>
              {verdict}
            </span>
          </div>
          <p className="mt-2 font-boardc text-2xl font-bold text-hi">
            {profile.label ||
              (profile.actor === 'AUTOMATED_BOT'
                ? 'Automated Bot'
                : profile.actor === 'HUMAN_OPERATOR'
                  ? 'Human Operator'
                  : 'Unclassified')}
            <span className="ml-2 font-board text-base font-semibold text-sig-amber">{profile.confidence ?? 0}%</span>
          </p>
          <p className="mt-1 text-[14.5px] text-cloud-2">
            {profile.reason || (loading ? 'Loading profile…' : 'Heuristic classifier')}
          </p>
          {profile.median_gap_ms != null && (
            <p className="mt-2 font-board text-[13px] text-cloud-3">
              Median gap: {profile.median_gap_ms} ms · Typos: {profile.typos ?? 0}
            </p>
          )}
        </div>

        <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
          <p className="text-[14px] font-medium text-cloud-3">Session state &amp; world</p>
          <dl className="mt-2 space-y-1.5 text-[14.5px]">
            <div className="flex justify-between gap-3">
              <dt className="text-cloud-3">IP / Surface</dt>
              <dd className="font-board text-hi">{liveSession.ip} · {liveSession.surface}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-cloud-3">World persistence</dt>
              <dd className="text-hi">Visit #{world.visits} · {world.custom_files} modified files</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-cloud-3">Status</dt>
              <dd className="font-semibold text-hi">
                {liveSession.blocked
                  ? 'Blocked'
                  : liveSession.end_reason
                    ? `Ended (${liveSession.end_reason})`
                    : 'Active'}
              </dd>
            </div>
          </dl>
          {liveSession.user_agent && (
            <p className="mt-2 truncate font-board text-[12.5px] text-cloud-3" title={liveSession.user_agent}>
              UA: {liveSession.user_agent}
            </p>
          )}
        </div>

        {/* Defender controls */}
        <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
          <p className="flex items-center gap-2 text-[14px] font-medium text-cloud-3">
            <Shield className="h-4 w-4" aria-hidden="true" />
            Defender actions
          </p>
          <form onSubmit={handleBreadcrumb} className="mt-2.5 space-y-2">
            <div className="flex gap-2">
              <select
                value={bcKind}
                onChange={(e) => setBcKind(e.target.value)}
                aria-label="Breadcrumb type"
                className="rounded border border-deck-500 bg-deck-800 px-2.5 py-1.5 text-[14px] text-hi"
              >
                <option value="credential">Credential canary</option>
                <option value="file">URL canary note</option>
                <option value="host">Staging host hint</option>
              </select>
              <input
                type="text"
                value={bcPath}
                onChange={(e) => setBcPath(e.target.value)}
                placeholder="Optional path (e.g. /home/admin/keys.env)"
                aria-label="Optional path for the breadcrumb file"
                className="min-w-0 flex-1 rounded border border-deck-500 bg-deck-800 px-2.5 py-1.5 font-board text-[13px] text-hi placeholder:text-cloud-3"
              />
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded bg-fill-amber px-3 py-1.5 text-[14px] font-bold text-strip-ink transition-colors hover:brightness-110 disabled:opacity-50"
              >
                <FilePlus2 className="h-4 w-4" aria-hidden="true" />
                Drop breadcrumb
              </button>
              <button
                type="button"
                disabled={busy || Boolean(liveSession.end_reason)}
                onClick={() => handleEndSession(false)}
                className="inline-flex items-center gap-1.5 rounded border border-deck-500 px-3 py-1.5 text-[14px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700 disabled:opacity-40"
              >
                <OctagonX className="h-4 w-4" aria-hidden="true" />
                End session
              </button>
              <button
                type="button"
                disabled={busy || Boolean(liveSession.blocked)}
                onClick={handleBlockIp}
                className="inline-flex items-center gap-1.5 rounded border border-sig-bot/70 px-3 py-1.5 text-[14px] font-semibold text-sig-bot transition-colors hover:bg-sig-bot/15 disabled:opacity-40"
              >
                <Ban className="h-4 w-4" aria-hidden="true" />
                {liveSession.blocked ? 'Blocked' : 'Block IP'}
              </button>
            </div>
          </form>
        </div>
      </div>

      {/* MITRE ATT&CK techniques & Canaries */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
          <h4 className="font-boardc text-xl font-semibold text-hi">MITRE ATT&amp;CK Mapping</h4>
          {mitre.length === 0 ? (
            <p className="mt-2 text-[15px] text-cloud-3">No MITRE techniques recorded for this session yet.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {mitre.map((t) => (
                <li key={t.id} className="flex items-center justify-between gap-3 rounded-sm bg-deck-800 px-3 py-2">
                  <div className="min-w-0">
                    <span className="mr-2 rounded-sm bg-deck-700 px-1.5 py-0.5 font-board text-[13px] font-semibold text-sig-amber">
                      {t.id}
                    </span>
                    <span className="text-[15px] text-hi">{t.name}</span>
                  </div>
                  <span className="shrink-0 font-board text-[13.5px] text-cloud-2">×{t.count}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
          <h4 className="font-boardc text-xl font-semibold text-hi">Origin and trace</h4>
          {prov.agent && (
            <p className="mt-2 rounded-sm bg-fill-bot px-3 py-1.5 text-[14.5px] font-semibold text-strip-ink">
              AI agent suspected: this session followed an instruction written for AI assistants.
            </p>
          )}
          <ul className="mt-2 space-y-1.5 text-[15px] text-cloud-2">
            {prov.origin.map((line) => (
              <li key={line}>{line}</li>
            ))}
            {prov.trace.map((t) => (
              <li key={t.text} className={t.tone === 'bad' ? 'text-sig-bot' : ''}>
                {t.text}
              </li>
            ))}
          </ul>
        </div>

        <HoneytokenLookup onUnauthorized={onUnauthorized} onOpenSession={onOpenSession} />

        <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
          <h4 className="font-boardc text-xl font-semibold text-hi">Canary Traps</h4>
          {canaries.length === 0 ? (
            <p className="mt-2 text-[15px] text-cloud-3">No per-session file/URL canaries downloaded or tripped yet.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {canaries.map((c) => (
                <li key={c.id} className="flex items-center justify-between gap-3 rounded-sm bg-deck-800 px-3 py-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className={`rounded-sm px-1.5 py-0.5 text-[12.5px] font-bold ${c.triggered ? 'bg-fill-bot text-strip-ink' : 'bg-deck-700 text-cloud-2'}`}>
                        {c.kind}
                      </span>
                      <span className="truncate font-board text-[13.5px] text-hi">{c.placement || c.filename}</span>
                    </div>
                    {c.triggered && (
                      <p className="mt-0.5 text-[13px] text-sig-bot">
                        Triggered {c.hit_count}× from {c.hit_ip}
                      </p>
                    )}
                  </div>
                  <span className={`shrink-0 text-[13.5px] font-semibold ${c.triggered ? 'text-sig-bot' : 'text-cloud-3'}`}>
                    {c.triggered ? 'TRIPPED' : 'Armed'}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}

