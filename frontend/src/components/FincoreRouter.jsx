import React, { useCallback, useEffect, useState } from 'react';

const FETCH_OPTS = { credentials: 'same-origin' };
const SOURCE_LABEL = { bait_path: 'Bait path hit', honeytoken: 'Honeytoken used' };

const stamp = (sec) => {
  const d = sec ? new Date(Number(sec) * 1000) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '';
};

/** "in 5 h" / "in 40 min" / "due now" for an entry's expiry (epoch seconds). */
export function expiresInSec(sec, now = Date.now()) {
  const t = Number(sec);
  if (!t) return '';
  const min = Math.round((t * 1000 - now) / 60000);
  if (min <= 0) return 'due now';
  if (min < 90) return `in ${min} min`;
  return `in ${Math.round(min / 60)} h`;
}

const btn = 'rounded border border-deck-500 px-2.5 py-1 text-[13.5px] font-semibold text-cloud hover:border-cloud-3 hover:bg-deck-700 disabled:opacity-50';

/**
 * Real-server routing: addresses the Fincore gateway sends to the honeynet. Pending entries wait for a person.
 */
export default function FincoreRouter({ onUnauthorized }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch('/api/fincore/hostile', FETCH_OPTS);
      if (res.status === 401) return onUnauthorized?.();
      if (!res.ok) throw new Error(String(res.status));
      setData(await res.json());
      setError('');
    } catch {
      setError('Could not load the routing list.');
    }
    return undefined;
  }, [onUnauthorized]);

  useEffect(() => {
    load();
    const id = setInterval(load, 15000);
    return () => clearInterval(id);
  }, [load]);

  const act = async (ip, verb) => {
    setBusy(ip);
    try {
      const url = `/api/fincore/hostile/${encodeURIComponent(ip)}${verb === 'approve' ? '/approve' : ''}`;
      const res = await fetch(url, { ...FETCH_OPTS, method: verb === 'approve' ? 'POST' : 'DELETE' });
      if (res.status === 401) return onUnauthorized?.();
      if (!res.ok) setError(verb === 'approve' ? 'Could not approve (the entry may have expired).' : 'Could not remove the entry.');
      else setError('');
    } catch {
      setError('Request failed.');
    }
    setBusy(null);
    return load();
  };

  const entries = data?.entries || [];
  const pending = data?.pending ?? 0;
  const gw = data?.gateway;

  return (
    <section aria-labelledby="fincore-router-h" className="shrink-0 border-t border-deck-600 bg-deck-900/80 px-5 py-3">
      <details open={pending > 0}>
        <summary className="cursor-pointer select-none font-board text-[15px] font-semibold text-hi">
          <span id="fincore-router-h">Real server routing</span>
          <span className="ml-3 text-[13.5px] font-normal text-cloud-3">
            {data ? `${pending} pending, ${data.approved} routed to the honeynet` : 'loading'}
          </span>
        </summary>

        <p className="mt-2 text-[13.5px] text-cloud-2">
          Routing sends the visitor to an emulated honeynet. Real users are never routed unless a person approves.
          {data?.auto_route && ' Auto-routing is ON for bait-path hits and honeytoken use only.'}
        </p>
        {gw && gw.status === 'failed' && (
          <p role="alert" className="mt-1 text-[13.5px] text-sig-bot">Gateway refused the last list: {gw.message}</p>
        )}
        {error && <p role="alert" className="mt-1 text-[13.5px] text-sig-bot">{error}</p>}

        {entries.length === 0 ? (
          <p className="mt-2 text-[13.5px] text-cloud-3">No hostile addresses. Everyone is served by the real server.</p>
        ) : (
          <div className="mt-2 max-h-56 overflow-y-auto">
            <table className="w-full text-left text-[13.5px]">
              <caption className="sr-only">Addresses the gateway routes, or may route, to the honeynet</caption>
              <thead>
                <tr className="text-cloud-3">
                  <th scope="col" className="py-1 pr-3 font-medium">Address</th>
                  <th scope="col" className="py-1 pr-3 font-medium">Signal</th>
                  <th scope="col" className="py-1 pr-3 font-medium">State</th>
                  <th scope="col" className="py-1 pr-3 font-medium">Expires</th>
                  <th scope="col" className="py-1 font-medium"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.ip} className="border-t border-deck-700">
                    <td className="py-1.5 pr-3 font-board text-hi">{e.ip}</td>
                    <td className="py-1.5 pr-3 text-cloud-2" title={e.detail || ''}>
                      {SOURCE_LABEL[e.source] || e.source}{e.hits > 1 ? `, ${e.hits} hits` : ''}
                      <span className="ml-1 text-cloud-3">{stamp(e.updated_at)}</span>
                    </td>
                    <td className="py-1.5 pr-3">
                      <span className={`rounded-sm px-1.5 py-0.5 text-[12.5px] font-semibold ${e.status === 'approved' ? 'bg-fill-ok text-strip-ink' : 'bg-fill-amber text-strip-ink'}`}>
                        {e.status === 'approved' ? 'Routed to honeynet' : 'Pending approval'}
                      </span>
                    </td>
                    <td className="py-1.5 pr-3 text-cloud-3">{expiresInSec(e.expires_at)}</td>
                    <td className="py-1.5 text-right">
                      <span className="inline-flex gap-2">
                        {e.status === 'pending' && (
                          <button type="button" className={btn} disabled={busy === e.ip} onClick={() => act(e.ip, 'approve')} aria-label={`Approve routing ${e.ip} to the honeynet`}>
                            Approve
                          </button>
                        )}
                        <button type="button" className={btn} disabled={busy === e.ip} onClick={() => act(e.ip, 'remove')} aria-label={`Remove ${e.ip} and send it back to the real server`}>
                          Remove
                        </button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </details>
    </section>
  );
}
