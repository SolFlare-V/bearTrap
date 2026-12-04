import React, { useEffect, useRef, useState } from 'react';
import { ChevronDown, LogOut, RefreshCw } from 'lucide-react';
import { TrapMark } from '@/components/TrapMark.jsx';
import ThemeSwitch from '@/components/ThemeSwitch.jsx';
import StatusLight from '@/components/StatusLight.jsx';

/** Top bar of the defender dashboard: brand, live connection, one expandable systems chip, counts, theme, refresh, sign out. */
export default function DashboardHeader({ wsState, health, healthError, aiName, sessionCount, eventCount, onRefresh, onSignOut }) {
  const [sysOpen, setSysOpen] = useState(false);
  const sysRef = useRef(null);
  const engineOk = !healthError && health?.status === 'ok';
  const dbOk = !healthError && Boolean(health?.database?.ok);
  const ghostOk = !healthError && Boolean(health?.ghost?.ok);

  useEffect(() => {
    if (!sysOpen) return undefined;
    const onKey = (e) => e.key === 'Escape' && setSysOpen(false);
    const onDown = (e) => sysRef.current && !sysRef.current.contains(e.target) && setSysOpen(false);
    document.addEventListener('keydown', onKey);
    document.addEventListener('mousedown', onDown);
    return () => {
      document.removeEventListener('keydown', onKey);
      document.removeEventListener('mousedown', onDown);
    };
  }, [sysOpen]);

  return (
    <header className="flex shrink-0 flex-wrap items-center justify-between gap-x-6 gap-y-1.5 border-b border-deck-600 bg-deck-800 px-4 py-2 sm:px-5 sm:py-3">
        <div className="flex items-center gap-3.5">
          <TrapMark className="h-10 w-10" />
          <div className="leading-tight">
            <h1 className="font-boardc text-[22px] font-semibold tracking-tight text-hi">BearTrap Watch</h1>
            <p className="hidden text-sm text-cloud-2 sm:block">Live attacker activity</p>
          </div>
          <span
            className={`ml-1 inline-flex items-center gap-2 rounded-full px-3 py-1 text-sm font-bold ${
              wsState === 'LIVE' ? 'bg-sig-ok/15 text-sig-ok' : 'bg-sig-amber/15 text-sig-amber'
            }`}
          >
            <span className={`h-2 w-2 rounded-full ${wsState === 'LIVE' ? 'animate-pulse bg-fill-ok' : 'bg-fill-amber'}`} aria-hidden="true" />
            {wsState}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <div ref={sysRef} className="relative">
            <button
              type="button"
              aria-expanded={sysOpen}
              aria-controls="systems-detail"
              onClick={() => setSysOpen((v) => !v)}
              className="inline-flex min-h-[2.75rem] items-center gap-1.5 rounded px-2 transition-colors hover:bg-deck-700 sm:min-h-0 sm:py-1"
            >
              <StatusLight
                ok={engineOk && dbOk && ghostOk}
                warn={!healthError && !(engineOk && dbOk && ghostOk)}
                label="Systems"
                value={healthError ? 'offline' : engineOk && dbOk && ghostOk ? 'all ok' : 'check'}
              />
              <ChevronDown className={`h-4 w-4 text-cloud-3 transition-transform ${sysOpen ? 'rotate-180' : ''}`} aria-hidden="true" />
            </button>
            {sysOpen && (
              <div id="systems-detail" className="absolute left-0 top-full z-40 mt-2 w-max max-w-[90vw] space-y-2 rounded border border-deck-600 bg-deck-800 p-3 shadow-lg sm:left-auto sm:right-0">
                <StatusLight ok={engineOk} warn={!engineOk && !healthError} label="Engine" value={healthError ? 'offline' : health?.status || '…'} />
                <div><StatusLight ok={dbOk} label="Database" value={dbOk ? 'ok' : 'error'} /></div>
                <div>
                  <StatusLight
                    ok={ghostOk}
                    warn={!ghostOk}
                    label="Ghost admin"
                    value={ghostOk ? (health?.ghost?.age_s != null ? `ok, ${health.ghost.age_s}s ago` : 'ok') : health?.ghost?.error || 'waiting'}
                  />
                </div>
                {aiName && <div><StatusLight ok label="AI" value={aiName} /></div>}
              </div>
            )}
          </div>

          <span className="hidden h-6 w-px bg-deck-600 md:block" aria-hidden="true" />

          <div className="flex items-baseline gap-5 text-[15px]">
            <span><span className="font-boardc text-xl font-semibold text-hi">{sessionCount}</span> <span className="text-cloud-2">sessions</span></span>
            <span><span className="font-boardc text-xl font-semibold text-hi">{eventCount}</span> <span className="text-cloud-2">events</span></span>
          </div>

          <ThemeSwitch />

          <button
            type="button"
            onClick={onRefresh}
            title="Refresh"
            aria-label="Refresh telemetry"
            className="inline-flex min-h-[2.75rem] min-w-[2.75rem] items-center justify-center rounded border border-deck-500 p-2 text-cloud-2 transition-colors hover:border-cloud-3 hover:bg-deck-700 hover:text-hi sm:min-h-0 sm:min-w-0"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={onSignOut}
            className="inline-flex min-h-[2.75rem] items-center gap-2 rounded border border-deck-500 px-3 py-1.5 text-[15px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700 sm:min-h-0"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
            <span>Sign out</span>
          </button>
        </div>
    </header>
  );
}
