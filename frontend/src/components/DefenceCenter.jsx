import React, { useCallback, useEffect, useState } from 'react';
import { Download, Pause, Play } from 'lucide-react';
import BeforeAfterCard from '@/components/BeforeAfterCard.jsx';

const FETCH_OPTS = { credentials: 'same-origin' };

const ACTION_LABEL = {
  auto_apply: 'Applied by the engine',
  hold: 'Held for review',
  failed: 'Gateway refused',
  expire: 'Expired and removed',
  verify: 'Gateway check',
  approve: 'Approved by a person',
  undo: 'Rolled back by a person',
  pause: 'Auto-apply paused',
  resume: 'Auto-apply resumed',
};

const stamp = (iso) => {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '';
};

/** "in 5 h" / "in 40 min" / "due now" for an auto rule's expiry. */
export function expiresIn(iso, now = Date.now()) {
  const t = iso ? new Date(iso).getTime() : NaN;
  if (Number.isNaN(t)) return '';
  const min = Math.round((t - now) / 60000);
  if (min <= 0) return 'due now';
  if (min < 90) return `in ${min} min`;
  return `in ${Math.round(min / 60)} h`;
}

const LAYERS = [
  ['Decoy', 'Looks real, runs nothing, and keeps the attacker busy while we watch.'],
  ['Model guard', 'Attacker text never steers the AI and secrets never reach it.'],
  ['Detect', 'Techniques are tagged to MITRE and canaries show what was stolen.'],
  ['Auto-vaccinate', 'A tested rule blocks the attack at the gateway, with expiry and undo.'],
  ['Your servers', 'Export rules, detections and a checklist to protect the real ones.'],
];

/** Small badge saying which server a rule is aimed at. */
export function TargetBadge({ target }) {
  const real = target === 'real';
  return (
    <span
      aria-label={real ? 'Target: real server' : 'Target: honeynet'}
      className={`rounded-sm px-1.5 py-0.5 text-[12.5px] font-semibold ${real ? 'bg-deck-700 text-sig-amber' : 'bg-deck-700 text-cloud-2'}`}
    >
      {real ? 'Real server' : 'Honeynet'}
    </span>
  );
}

function download(name, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/**
 * Defence activity: what the engine applied by itself, what it held back and why, the pause switch, the audit trail,
 * and the rules a real server can use. Everything shown comes from the engine's records.
 */
export default function DefenceCenter({ rules = [], verified = [], onUnauthorized, onUndo, onApprove }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [bundleError, setBundleError] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await fetch('/api/defense/activity', FETCH_OPTS);
      if (res.status === 401) return onUnauthorized?.();
      if (!res.ok) throw new Error(String(res.status));
      setData(await res.json());
      setError('');
    } catch {
      setError('Could not load defence activity.');
    }
  }, [onUnauthorized]);

  useEffect(() => {
    load();
  }, [load, rules]);

  const toggle = async () => {
    if (!data) return;
    setBusy(true);
    try {
      const res = await fetch('/api/defense/auto-apply', {
        ...FETCH_OPTS,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !data.status.enabled }),
      });
      if (res.status === 401) return onUnauthorized?.();
      await load();
    } finally {
      setBusy(false);
    }
  };

  const getBundle = async (kind) => {
    setBundleError('');
    try {
      const res = await fetch('/api/defense/bundle', FETCH_OPTS);
      if (res.status === 401) return onUnauthorized?.();
      if (!res.ok) throw new Error(String(res.status));
      const b = await res.json();
      if (kind === 'nginx') download('beartrap-nginx-rules.conf', b.nginx);
      else if (kind === 'sigma') download('beartrap-sigma.yml', b.sigma, 'text/yaml');
      else if (kind === 'watchlist') download('beartrap-burned-credentials.json', JSON.stringify(b.watchlist, null, 2), 'application/json');
      else download('beartrap-hardening-checklist.txt', b.checklist.map((x, i) => `${i + 1}. ${x}`).join('\n') + '\n');
    } catch {
      setBundleError('Could not build the defence bundle.');
    }
    return undefined;
  };

  const getExport = async (kind) => {
    setBundleError('');
    const meta = {
      stix: ['beartrap-indicators.stix.json', 'application/json'],
      csv: ['beartrap-indicators.csv', 'text/csv'],
      ratelimit: ['beartrap-ratelimit.conf', 'text/plain'],
    }[kind];
    try {
      const res = await fetch(`/api/defense/export/${kind}`, FETCH_OPTS);
      if (res.status === 401) return onUnauthorized?.();
      if (!res.ok) throw new Error(String(res.status));
      const ct = res.headers.get('content-type') || '';
      const body = ct.includes('json') ? JSON.stringify(await res.json(), null, 2) : await res.text();
      download(meta[0], body, meta[1]);
    } catch {
      setBundleError('Could not build that export. The backend may need a restart.');
    }
    return undefined;
  };

  if (error) return <p role="alert" className="mb-4 text-[15px] text-sig-bot">{error}</p>;
  if (!data) return <p className="mb-4 text-[15px] text-cloud-3">Loading defence activity…</p>;

  const { status, audit = [], rules: tracked = [] } = data;
  const live = tracked.filter((r) => r.auto && r.status === 'APPLIED');
  const held = tracked.filter((r) => r.status === 'PENDING' && r.hold_reason);

  return (
    <section aria-label="Defence activity" className="mb-6 rounded border border-deck-600 bg-deck-900/80 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-boardc text-2xl font-semibold text-hi">Defence activity</h3>
          <p className="text-[15px] text-cloud-2">
            Auto-apply is <strong className="text-hi">{status.enabled ? 'on' : 'paused'}</strong>. {status.applied_last_hour} of {status.cap_per_hour} rules used this hour.
            Each automatic rule is tested against normal traffic first, expires on its own, and can be undone.
          </p>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={status.enabled}
          disabled={busy}
          onClick={toggle}
          className="inline-flex items-center gap-1.5 rounded border border-deck-500 px-3.5 py-1.5 text-[15px] font-semibold text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700 disabled:opacity-50"
        >
          {status.enabled ? <Pause className="h-4 w-4" aria-hidden="true" /> : <Play className="h-4 w-4" aria-hidden="true" />}
          {status.enabled ? 'Pause auto-apply' : 'Resume auto-apply'}
        </button>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <div>
          <p className="text-[13px] font-medium uppercase tracking-wide text-cloud-3">Live automatic rules</p>
          {live.length === 0 ? (
            <p className="mt-1 text-[15px] text-cloud-2">None right now.</p>
          ) : (
            <ul className="mt-1 space-y-1.5">
              {live.map((r) => (
                <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 text-[15px] text-cloud">
                  <span>
                    <span className="font-board text-sig-amber">{r.attack}</span> rule #{r.id} <TargetBadge target={r.target} />, expires {expiresIn(r.expires_at)}
                  </span>
                  {onUndo && (
                    <button type="button" onClick={() => onUndo(r.id).then(load)} className="rounded border border-deck-500 px-2.5 py-1 text-[13.5px] font-semibold text-cloud hover:border-cloud-3 hover:bg-deck-700">
                      Undo
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 text-[13px] font-medium uppercase tracking-wide text-cloud-3">Held for review</p>
          {held.length === 0 ? (
            <p className="mt-1 text-[15px] text-cloud-2">Nothing is waiting.</p>
          ) : (
            <ul className="mt-1 space-y-1.5">
              {held.map((r) => (
                <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 text-[15px] text-cloud">
                  <span>
                    <span className="font-board text-sig-amber">{r.attack}</span> rule #{r.id} <TargetBadge target={r.target} />: {r.hold_reason}
                  </span>
                  {onApprove && r.target === 'real' && (
                    <button
                      type="button"
                      aria-label={`Approve real server rule ${r.id}`}
                      onClick={() => Promise.resolve(onApprove(r.id)).then(load)}
                      className="rounded border border-deck-500 px-2.5 py-1 text-[13.5px] font-semibold text-cloud hover:border-cloud-3 hover:bg-deck-700"
                    >
                      Approve
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div>
          <p className="text-[13px] font-medium uppercase tracking-wide text-cloud-3">Audit log</p>
          {audit.length === 0 ? (
            <p className="mt-1 text-[15px] text-cloud-2">No defence actions yet.</p>
          ) : (
            <ol className="mt-1 max-h-48 space-y-1 overflow-y-auto pr-1">
              {audit.slice(0, 20).map((a) => (
                <li key={a.id} className="text-[14.5px] text-cloud-2">
                  <span className="text-cloud-3">{stamp(a.created_at)}</span> <span className="font-semibold text-cloud">{ACTION_LABEL[a.action] || a.action}</span>
                  {a.rule_id ? ` · #${a.rule_id}` : ''} {a.detail ? `· ${a.detail}` : ''}
                </li>
              ))}
            </ol>
          )}
        </div>
      </div>

      <BeforeAfterCard verified={verified} />

      <div className="mt-4 border-t border-deck-600 pt-3">
        <p className="text-[13px] font-medium uppercase tracking-wide text-cloud-3">How the layers fit together</p>
        <ol className="mt-2 grid gap-2 sm:grid-cols-2 xl:grid-cols-5" aria-label="Defence layers">
          {LAYERS.map(([name, text], i) => (
            <li key={name} className="rounded-sm bg-deck-800 px-3 py-2">
              <p className="font-boardc text-[15px] font-semibold text-hi">{i + 1}. {name}</p>
              <p className="mt-0.5 text-[13.5px] text-cloud-2">{text}</p>
            </li>
          ))}
        </ol>
      </div>
      <div className="mt-4 border-t border-deck-600 pt-3">
        <p className="text-[13px] font-medium uppercase tracking-wide text-cloud-3">Take it to your real servers</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {[
            ['nginx', 'Nginx rules'],
            ['sigma', 'Sigma detections'],
            ['watchlist', 'Burned-credential watchlist'],
            ['checklist', 'Hardening checklist'],
            ['stix', 'STIX indicators'],
            ['csv', 'CSV indicators'],
            ['ratelimit', 'Rate-limit config'],
          ].map(([kind, label]) => (
            <button
              key={kind}
              type="button"
              onClick={() => (['stix', 'csv', 'ratelimit'].includes(kind) ? getExport(kind) : getBundle(kind))}
              className="inline-flex items-center gap-1.5 rounded border border-deck-500 px-3 py-1.5 text-[14.5px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              {label}
            </button>
          ))}
        </div>
        {bundleError && <p role="alert" className="mt-2 text-[14.5px] text-sig-bot">{bundleError}</p>}
        <p className="mt-2 text-[13.5px] text-cloud-3">Files are for a person to review. Nothing is deployed from here.</p>
      </div>
    </section>
  );
}
