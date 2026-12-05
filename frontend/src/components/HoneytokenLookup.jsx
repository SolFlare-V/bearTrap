import React, { useState } from 'react';
import { Search } from 'lucide-react';
import { cleanToken } from '@/lib/demoInsights.js';

/** Paste a fake account number or credential and see which attacker session it was handed to. */
export default function HoneytokenLookup({ onUnauthorized, onOpenSession }) {
  const [value, setValue] = useState('');
  const [state, setState] = useState(null); // { kind: 'found'|'none'|'error'|'invalid', data }
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    const token = cleanToken(value);
    if (!token) {
      setState({ kind: 'invalid' });
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/honeytoken/decode', {
        credentials: 'same-origin',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ value: token }),
      });
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) setState({ kind: 'error' });
      else setState(data.found ? { kind: 'found', data } : { kind: 'none' });
    } catch {
      setState({ kind: 'error' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="Honeytoken lookup" className="rounded border border-deck-600 bg-deck-900/80 p-4">
      <p className="flex items-center gap-2 text-[14px] font-medium text-cloud-3">
        <Search className="h-4 w-4" aria-hidden="true" />
        Honeytoken lookup
      </p>
      <p className="mt-1 text-[14px] text-cloud-2">Paste a fake account number or credential found elsewhere to see which session it was given to.</p>
      <form onSubmit={submit} className="mt-2 flex gap-2">
        <label className="sr-only" htmlFor="honeytoken-input">Fake account number or credential</label>
        <input
          id="honeytoken-input"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          maxLength={300}
          autoComplete="off"
          spellCheck={false}
          className="min-w-0 flex-1 rounded border border-deck-500 bg-deck-800 px-2.5 py-1.5 font-board text-[14px] text-hi"
          placeholder="e.g. 4417-0000-1234"
        />
        <button type="submit" disabled={busy} className="rounded border border-deck-500 px-3 py-1.5 text-[14px] font-semibold text-cloud hover:border-cloud-3 hover:bg-deck-700 disabled:opacity-50">
          {busy ? 'Looking…' : 'Look up'}
        </button>
      </form>
      <div role="status" className="mt-2 text-[14.5px]">
        {state?.kind === 'found' && (
          <p className="text-cloud">
            Handed to session <span className="font-board text-sig-amber">{String(state.data.session_id ?? '').slice(0, 40)}</span>
            {state.data.ip ? <> from <span className="font-board text-hi">{String(state.data.ip).slice(0, 60)}</span></> : null}
            {state.data.first_seen ? <>, first seen {String(state.data.first_seen).slice(0, 40)}</> : null}.{' '}
            {onOpenSession && state.data.session_id && (
              <button type="button" onClick={() => onOpenSession(state.data.session_id)} className="font-semibold text-sig-amber underline">Watch that session</button>
            )}
          </p>
        )}
        {state?.kind === 'none' && <p className="text-cloud-2">No session was given that value.</p>}
        {state?.kind === 'invalid' && <p className="text-sig-amber">Enter at least 3 characters.</p>}
        {state?.kind === 'error' && <p className="text-sig-bot">Lookup is unavailable right now.</p>}
      </div>
    </section>
  );
}
