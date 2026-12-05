import React, { useEffect, useState } from 'react';
import { realityView } from '@/lib/demoInsights.js';

const BAR = { high: 'bg-fill-ok', mid: 'bg-fill-amber', low: 'bg-fill-bot' };

/** How convincing the decoy is (0-100) from GET /api/reality. Renders nothing until the backend answers. */
export default function RealityGauge({ onUnauthorized }) {
  const [view, setView] = useState(null);

  useEffect(() => {
    let alive = true;
    fetch('/api/reality', { credentials: 'same-origin' })
      .then((res) => {
        if (res.status === 401) {
          onUnauthorized?.();
          return null;
        }
        return res.ok ? res.json() : null;
      })
      .then((d) => alive && setView(realityView(d)))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [onUnauthorized]);

  if (!view) return null;
  const label = 'Reality score: how convincing the fake system looks';
  return (
    <section aria-label="Reality score" className="mt-6 rounded-[8px] border border-deck-600 bg-deck-800 px-5 py-4">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4">
        <h3 className="font-boardc text-[18px] font-semibold text-hi">Reality score</h3>
        <p className="font-boardc text-[22px] font-bold text-hi">{view.score}<span className="text-[14px] text-cloud-3"> / 100</span></p>
      </div>
      <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={view.score} aria-valuetext={`${view.score} out of 100`} className="mt-2 h-3 w-full overflow-hidden rounded bg-deck-600">
        <div className={`h-full ${BAR[view.level]} transition-[width] duration-700 motion-reduce:transition-none`} style={{ width: `${view.score}%` }} />
      </div>
      {view.note && <p className="mt-2 text-[14.5px] text-cloud-2">{view.note}</p>}
      {view.checks.length > 0 && (
        <ul className="mt-2 grid gap-x-6 gap-y-1 text-[14px] sm:grid-cols-2">
          {view.checks.map((c) => (
            <li key={c.name} className="text-cloud-2">
              <span className={c.passed ? 'font-semibold text-sig-ok' : 'font-semibold text-sig-amber'}>{c.passed ? 'Pass' : 'Weak'}</span>{' '}
              <span className="text-cloud">{c.name}</span>{c.detail ? `: ${c.detail}` : ''}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
