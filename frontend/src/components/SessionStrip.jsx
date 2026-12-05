import React from 'react';
import { DepthGauge } from '@/components/DepthGauge.jsx';
import { isSimulatedIp } from '@/lib/provenance.js';

// Bots use violet so red stays reserved for blocked sessions and canary hits.
const ACTOR = {
  AUTOMATED_BOT: { code: 'BOT', label: 'Bot', cell: 'bg-fill-ai' },
  HUMAN_OPERATOR: { code: 'HUM', label: 'Human', cell: 'bg-fill-human' },
};
const UNKNOWN = { code: 'UNK', label: 'Unclassified', cell: 'bg-[#aab6c6]' };

/** Plain words for the engine's end reasons, with a tooltip saying what each means. */
const END_REASON = {
  IDLE: ['Idle', 'The attacker stopped sending anything, so the session was closed.'],
  MAX_TIME: ['Time limit reached', 'The session hit its maximum length and was closed by the trap.'],
  HIGH_VALUE: ['High value target', 'The attacker reached the most sensitive bait, so the session was ended.'],
};
export const endReasonText = (r) => END_REASON[r]?.[0] || String(r || '').toLowerCase().replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());

const clock = (iso) => {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }) : '';
};

/**
 * One attacker as a flight strip. Cocked = new activity nobody has acknowledged: the strip slides out of line
 * and wears an amber outline. Selecting a strip acknowledges it and drops it back into line.
 * Uses the theme tokens, so it is a dark card in dark mode and a white card in light mode.
 */
export default function SessionStrip({ session, selected, cocked, onSelect, age }) {
  const actor = ACTOR[session.actor] || UNKNOWN;
  const where = session.surface === 'TERMINAL' ? 'Terminal' : 'Portal';
  const shortId = String(session.id || '').slice(0, 6);
  const started = clock(session.started_at);
  return (
    <li className="pr-5">
      <button
        type="button"
        onClick={onSelect}
        aria-pressed={selected}
        className={`group relative flex w-full items-stretch overflow-hidden rounded-[5px] border border-deck-600 bg-deck-800 text-left text-hi transition-transform duration-300 ease-out ${
          cocked ? 'translate-x-3 ring-2 ring-sig-amber' : ''
        } ${selected ? 'ring-2 ring-hi' : 'hover:bg-deck-700'}`}
      >
        {/* callsign cell: who it is, in words as well as colour */}
        <span className={`flex w-14 shrink-0 items-center justify-center ${actor.cell} font-boardc font-bold leading-none text-strip-ink`}>
          <span className="text-[17px] tracking-wide">{actor.code}</span>
        </span>

        <span className="min-w-0 flex-1 px-3 py-2.5">
          <span className="block truncate font-boardc text-[22px] font-semibold leading-tight">{session.ip}</span>
          <span className="mt-0.5 block truncate text-[14px] text-cloud-3">
            #{shortId}
            {started && `, started ${started}`}
          </span>
          <span className="block truncate text-[15px] text-cloud-2">
            {session.event_count ?? 0} events, {where.toLowerCase()}, {age}
            {session.visits > 1 && <span className="font-semibold text-hi">, visit {session.visits}</span>}
          </span>
          <span className="mt-1 flex flex-wrap gap-1.5">
            {isSimulatedIp(session.ip) && (
              <span className="inline-block rounded-sm bg-deck-600 px-1.5 py-px text-[13px] font-bold leading-snug text-cloud">Simulated</span>
            )}
            {cocked && (
              <span className="inline-block rounded-sm bg-fill-amber px-1.5 py-px text-[13px] font-bold leading-snug text-strip-ink">
                New activity
              </span>
            )}
            {session.blocked ? (
              <span className="inline-block rounded-sm bg-fill-bot px-1.5 py-px text-[12.5px] font-bold leading-snug text-strip-ink">
                Blocked
              </span>
            ) : session.end_reason ? (
              <span
                title={END_REASON[session.end_reason]?.[1] || `Session ended: ${endReasonText(session.end_reason)}`}
                className="inline-block rounded-sm bg-deck-700 px-1.5 py-px text-[12.5px] font-semibold leading-snug text-cloud-2"
              >
                {endReasonText(session.end_reason)}
              </span>
            ) : null}
          </span>
        </span>

        <span className="flex w-[6.25rem] shrink-0 flex-col justify-center gap-1.5 py-2.5 pr-3">
          <span className="self-end font-boardc text-[26px] font-bold leading-none">{session.depth ?? 0}</span>
          <DepthGauge depth={session.depth} />
          <span className="sr-only">depth {session.depth ?? 0}</span>
        </span>
      </button>
    </li>
  );
}
