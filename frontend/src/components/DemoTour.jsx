import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Play, RotateCcw, Square } from 'lucide-react';

/**
 * Guided demo: pick a scripted attacker and watch it walk through the trap while the dashboard reacts.
 * The attacker runs inside the engine against its own public routes from a documentation-range IP (see
 * backend/middleware/demo_runner.py). Nothing is executed; this panel only starts, stops and reports progress.
 */

const FETCH = { credentials: 'include' };
const WATCH = {
  bot: 'Watch the Live Feed fill quickly, the threat level rise, and a vaccination rule appear in Defense.',
  human: 'Watch the marker slide along the attack map: backups, credential, database, persistence. A canary alert fires at the end.',
  agent: 'Watch for the AI agent suspected banner in the dossier and a model probe blocked entry in the Live Feed.',
  scanner: 'Watch the scanner probes land on fake file routes and the injection payloads get drafted into rules.',
  pivot: 'Watch the Investigation view: the attacker finds the SSH key, then hops app-02 then db-admin. Each hop is an emulated host on the simulated honeynet.',
};

export default function DemoTour({ onSelectSession, onUnauthorized }) {
  const [personas, setPersonas] = useState([]);
  const [status, setStatus] = useState(null);
  const [choice, setChoice] = useState('human');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const followed = useRef(null);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const call = useCallback(
    async (path, init) => {
      const res = await fetch(path, { ...FETCH, ...init });
      if (res.status === 401 || res.status === 403) {
        onUnauthorized?.();
        throw new Error('Your defender session has ended. Sign in again.');
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data?.detail || `Request failed (${res.status})`);
      return data;
    },
    [onUnauthorized],
  );

  useEffect(() => {
    let cancelled = false;
    call('/api/demo/personas')
      .then((d) => !cancelled && setPersonas(Array.isArray(d?.personas) ? d.personas : []))
      .catch(() => !cancelled && setError('The demo is not available on this engine build.'));
    call('/api/demo/status')
      .then((d) => !cancelled && setStatus(d))
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [call]);

  const running = Boolean(status?.running);
  useEffect(() => {
    if (!running) return undefined;
    const id = setInterval(() => {
      call('/api/demo/status')
        .then((d) => alive.current && setStatus(d))
        .catch(() => {});
    }, 1000);
    return () => clearInterval(id);
  }, [running, call]);

  // Jump to the demo attacker once its session exists, once per run.
  useEffect(() => {
    const sid = status?.session_id;
    if (sid && followed.current !== `${status.started_at}`) {
      followed.current = `${status.started_at}`;
      onSelectSession?.(sid);
    }
  }, [status, onSelectSession]);

  const start = async () => {
    setBusy(true);
    setError('');
    try {
      const d = await call('/api/demo/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ persona: choice }),
      });
      setStatus(d?.status || d);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const reset = async () => {
    setBusy(true);
    setError('');
    try {
      await call('/api/demo/reset', { method: 'POST' });
      window.location.reload();
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      const d = await call('/api/demo/stop', { method: 'POST' });
      setStatus(d?.status || d);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  if (!personas.length && !error) return null;
  const pct = status?.total ? Math.min(100, Math.round((status.step / status.total) * 100)) : 0;
  const finished = status && !status.running && status.finished_at;
  const failed = Boolean(finished && status.error);
  const expanded = open || running;

  return (
    <section aria-label="Guided demo" className="mb-4 rounded-[8px] border border-deck-600 bg-deck-800 px-4 py-3">
      <button
        type="button"
        aria-expanded={expanded}
        disabled={running}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full flex-wrap items-baseline justify-between gap-x-4 text-left"
      >
        <span className="inline-flex items-center gap-1.5 font-boardc text-[18px] font-semibold text-hi">
          {expanded ? <ChevronDown className="h-4 w-4" aria-hidden="true" /> : <ChevronRight className="h-4 w-4" aria-hidden="true" />}
          Guided demo
        </span>
        <span className="text-[14px] text-cloud-3">
          {expanded ? 'Run a scripted attacker and watch the trap respond. Nothing real is touched.' : 'Show a scripted attacker walking through the trap'}
        </span>
      </button>

      {expanded && personas.length > 0 && (
        <fieldset className="mt-2 grid gap-2 sm:grid-cols-2 xl:grid-cols-4" disabled={running}>
          <legend className="sr-only">Choose an attacker</legend>
          {personas.map((p) => (
            <label
              key={p.key}
              className={`cursor-pointer rounded-[6px] border px-3 py-2 text-[14px] leading-snug transition-colors has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-hi ${
                choice === p.key ? 'border-fill-amber bg-deck-700' : 'border-deck-600 hover:bg-deck-700'
              } ${running ? 'opacity-60' : ''}`}
            >
              <input type="radio" name="demo-persona" value={p.key} checked={choice === p.key} onChange={() => setChoice(p.key)} className="sr-only" />
              <span className="flex items-center justify-between font-semibold text-hi">
                {p.label}
                {choice === p.key && <Check className="h-4 w-4 text-sig-amber" strokeWidth={3} aria-hidden="true" />}
              </span>
              <span className="block text-cloud-2">{p.blurb}</span>
            </label>
          ))}
        </fieldset>
      )}

      {expanded && <div className="mt-3 flex flex-wrap items-center gap-3">
        {running ? (
          <button
            type="button"
            onClick={stop}
            disabled={busy}
            className="inline-flex items-center gap-2 rounded border border-deck-500 px-3.5 py-1.5 text-[14.5px] font-semibold text-cloud transition-colors hover:bg-deck-700 disabled:opacity-50"
          >
            <Square className="h-4 w-4" aria-hidden="true" />
            Stop demo
          </button>
        ) : (
          <button
            type="button"
            onClick={start}
            disabled={busy || !personas.length}
            className="inline-flex items-center gap-2 rounded bg-fill-amber px-3.5 py-1.5 text-[14.5px] font-bold text-strip-ink transition-colors hover:brightness-110 disabled:opacity-50"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {finished ? 'Run again' : 'Start demo'}
          </button>
        )}
        {!running && (
          <button
            type="button"
            onClick={reset}
            disabled={busy}
            className="inline-flex items-center gap-2 rounded border border-deck-500 px-3.5 py-1.5 text-[14.5px] font-semibold text-cloud transition-colors hover:bg-deck-700 disabled:opacity-50"
            title="Removes sessions from the demo's documentation-range addresses, their rules, and the defence audit log"
          >
            <RotateCcw className="h-4 w-4" aria-hidden="true" />
            Clear demo data
          </button>
        )}
        {status && (running || finished) && (
          <div className="min-w-0 flex-1 basis-[14rem]" role="status" aria-live="polite">
            <div className="h-2 overflow-hidden rounded bg-deck-600" aria-hidden="true">
              <div className={`h-full transition-[width] duration-500 motion-reduce:transition-none ${failed ? 'bg-fill-bot' : finished ? 'bg-fill-ok' : 'bg-fill-amber'}`} style={{ width: `${running ? pct : failed ? pct : 100}%` }} />
            </div>
            <p className={`mt-1 flex items-center gap-1.5 text-[14px] ${failed ? 'font-semibold text-sig-bot' : finished ? 'font-semibold text-sig-ok' : 'text-cloud-2'}`}>
              {finished && !failed && <Check className="h-4 w-4 shrink-0" strokeWidth={3} aria-hidden="true" />}
              <span className="min-w-0 break-words">
                {status.error ? `Failed: ${status.error}` : running ? `Step ${status.step} of ${status.total}: ${status.message}` : status.message}
              </span>
            </p>
          </div>
        )}
      </div>

      }
      {running && WATCH[status?.persona] && <p className="mt-2 text-[14px] text-cloud-2">{WATCH[status.persona]}</p>}
      {error && (
        <p role="alert" className="mt-2 text-[14px] font-medium text-sig-bot">
          {error}
        </p>
      )}
    </section>
  );
}
