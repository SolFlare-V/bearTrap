import React, { useMemo } from 'react';
import { Eye } from 'lucide-react';
import TerminalMirror from '@/components/TerminalMirror.jsx';
import IntentBadge from '@/components/IntentBadge.jsx';
import BeforeAfterCard from '@/components/BeforeAfterCard.jsx';
import { intentView, returningNote } from '@/lib/demoInsights.js';

const stamp = (iso) => {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '';
};

/**
 * Presenter view: what the attacker sees on the left, what the defender sees on the right, for the focused session.
 * Stacks on narrow screens.
 */
export default function DemoSplit({ session, events, detail, verified }) {
  const intent = intentView(detail?.intent);
  const returning = returningNote(detail?.returning_match);
  const rows = useMemo(
    () => (Array.isArray(events) ? events : []).filter((e) => e && (!session || e.session_id === session.id)).slice(0, 40),
    [events, session],
  );

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-4 overflow-y-auto overflow-x-hidden bg-deck-900 p-5 [&>*]:shrink-0">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <h2 className="font-boardc text-2xl font-semibold text-hi">Split-screen demo</h2>
        <p className="text-[15px] text-cloud-2">
          {session
            ? `Following ${session.ip}${session.surface ? ` (${session.surface === 'TERMINAL' ? 'terminal' : 'portal'})` : ''}`
            : 'Start the demo on the Overview tab, or open the portal, and it appears here.'}
        </p>
        {intent && <IntentBadge intent={intent} />}
      </div>
      {(intent?.verdict || returning) && (
        <p className="text-[15px] text-hi">
          {intent?.verdict}
          {returning && <span className="ml-2 text-sig-amber">{returning}</span>}
        </p>
      )}

      <div className="grid shrink-0 grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="flex h-[22rem] min-h-0 flex-col lg:h-[28rem]">
          <p className="mb-1 text-[13px] font-medium uppercase tracking-wide text-cloud-3">Attacker</p>
          <div className="flex min-h-0 flex-1 flex-col [&>section]:flex-1">
            <TerminalMirror events={events} session={session} />
          </div>
        </div>

        <section aria-label="Defender view" className="flex h-[22rem] min-h-0 flex-col lg:h-[28rem]">
          <p className="mb-1 text-[13px] font-medium uppercase tracking-wide text-cloud-3">Defender</p>
          <div className="flex min-h-0 flex-1 flex-col rounded-[8px] border border-deck-600 bg-deck-900">
            <header className="flex items-center gap-2 border-b border-deck-600 px-3 py-2">
              <Eye className="h-4 w-4 text-cloud-3" aria-hidden="true" />
              <h3 className="font-boardc text-[16px] font-semibold text-hi">What we see</h3>
            </header>
            <ol className="min-h-0 flex-1 space-y-1.5 overflow-y-auto px-3 py-2 text-[14px]" tabIndex={0} aria-label="Defender events, newest first">
              {rows.length === 0 ? (
                <li className="text-cloud-3">No events yet for this session.</li>
              ) : (
                rows.map((ev) => (
                  <li key={ev.id} className="break-words text-cloud-2">
                    <span className="text-cloud-3">{stamp(ev.created_at)}</span>{' '}
                    <span className="rounded-sm bg-deck-700 px-1.5 py-px text-[12.5px] font-semibold text-cloud">{String(ev.type || 'EVENT').slice(0, 24)}</span>
                    {ev.mitre_id && <span className="ml-1 font-board text-sig-amber">{String(ev.mitre_id).slice(0, 16)}</span>}{' '}
                    <span className="text-hi">{String(ev.input ?? '').slice(0, 120)}</span>
                  </li>
                ))
              )}
            </ol>
          </div>
        </section>
      </div>

      <BeforeAfterCard verified={verified} />
    </div>
  );
}
