import React, { useMemo } from 'react';
import { groupByStage, headline, summarize } from '@/lib/trapStats.js';

const MARKER = {
  BOT: { letter: 'B', word: 'bot', live: 'bg-fill-ai text-strip-ink border-transparent' },
  HUM: { letter: 'H', word: 'human', live: 'bg-fill-human text-strip-ink border-transparent' },
  UNK: { letter: 'U', word: 'unknown', live: 'bg-fill-amber text-strip-ink border-transparent' },
};

function Marker({ m }) {
  const meta = MARKER[m.code] || MARKER.UNK;
  const cls = m.muted ? 'border-deck-500 bg-transparent text-cloud-3' : meta.live;
  return (
    <span
      title={`${meta.word}${m.muted ? ', blocked or ended' : ''}`}
      className={`inline-flex h-5 w-5 items-center justify-center rounded-sm border text-[14px] font-bold leading-none ${cls}`}
    >
      {meta.letter}
    </span>
  );
}

function Stage({ step, name, sub, group, children }) {
  return (
    <li className="relative grid grid-cols-[8.5rem_minmax(0,1fr)_auto] items-center gap-x-3 py-[3px] pl-3">
      <p className="font-boardc text-[15px] font-semibold leading-tight text-hi">
        <span className="text-cloud-3">{step}</span> {name}
      </p>
      <p className="min-w-0 text-[14px] leading-tight text-cloud-3">{sub}</p>
      <div
        className="flex min-w-0 flex-wrap items-center justify-end gap-[3px]"
        aria-hidden="true"
      >
        {group ? (
          <>
            <span className="mr-1 min-w-[1ch] text-[14px] font-semibold text-hi">{group.total}</span>
            {group.shown.map((m) => (
              <Marker key={m.id} m={m} />
            ))}
            {group.overflow > 0 && <span className="pl-0.5 text-[14px] font-semibold text-cloud-2">+{group.overflow}</span>}
          </>
        ) : (
          <span className="text-[14px] text-cloud-2">{children}</span>
        )}
      </div>
    </li>
  );
}

function Fact({ label, value, note }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-deck-600/70 py-[3px] last:border-b-0">
      <dt className="text-[14px] leading-tight text-cloud-3">{label}</dt>
      <dd className="text-right text-[14px] leading-tight text-hi">
        {value}
        {note && <span className="text-cloud-2">{note}</span>}
      </dd>
    </div>
  );
}

/**
 * Trap layout strip: headline "attacker time wasted" plus a schematic of the trap with live session counts per stage.
 * It is a schematic of the trap, not a map. All numbers come from lib/trapStats.js.
 * Layout reacts to the width of its own column (container query), not the window, because the sessions sidebar
 * takes a third of the screen.
 */
export default function TrapLayout({ sessions, metrics, milestones }) {
  const h = useMemo(() => headline(metrics), [metrics]);
  const g = useMemo(() => groupByStage(sessions, milestones), [sessions, milestones]);
  const summary = useMemo(() => summarize(sessions, metrics, milestones), [sessions, metrics, milestones]);
  const numSize = h.dwellText.length > 6 ? 'text-[34px]' : 'text-[44px]';

  return (
    <section aria-label={summary} className="shrink-0 border-b border-deck-600 bg-deck-900 [container-type:inline-size]">
      <div className="grid gap-x-6 gap-y-3 px-5 py-2.5 [@container(min-width:44rem)]:grid-cols-[minmax(0,29rem)_minmax(0,1fr)]">
        <div className="grid min-w-0 gap-x-4 gap-y-2 [@container(min-width:30rem)]:grid-cols-[13rem_minmax(0,1fr)] [@container(min-width:30rem)]:items-center">
          <div className="min-w-0">
            <p className="text-[14px] leading-tight text-cloud-3">Attacker time wasted</p>
            <p className={`font-boardc ${numSize} font-bold leading-[1.1] text-sig-amber`}>{h.dwellText}</p>
            <p className="text-[14px] leading-tight text-cloud-2">Delay the trap added to this attacker&apos;s replies</p>
          </div>
          <dl className="min-w-0">
            <Fact label="Techniques mapped" value={`${h.techniquePct}%`} />
            <Fact label="Canary hits" value={h.canaryHits} />
            <Fact label="Rules enforced" value={h.rulesApplied} note={`, ${h.rulesPending} waiting`} />
            <Fact label="Replies from" value={`${h.cache} cache`} note={`, ${h.llm} AI`} />
          </dl>
        </div>

        <div className="min-w-0 border-t border-deck-600 pt-2 [@container(min-width:44rem)]:border-l [@container(min-width:44rem)]:border-t-0 [@container(min-width:44rem)]:pl-5 [@container(min-width:44rem)]:pt-0">
          <p className="mb-1 text-[14px] leading-tight text-cloud-3">
            Furthest stage reached. A schematic, not a map.
          </p>
          <ol className="relative border-l border-deck-500">
            <Stage step="1" name="Entry" sub="portal :8080" group={g.entry} />
            <Stage step="2" name="Virtual shell" sub="prod-fin-srv-01" group={g.shell} />
            <Stage step="3" name="Bait chain" sub="backups, creds, database host" group={g.bait} />
            <Stage step="4" name="Tripwires" sub="canaries, Nginx rules">
              {h.canaryHits} {h.canaryHits === 1 ? 'hit' : 'hits'}, {h.rulesApplied} {h.rulesApplied === 1 ? 'rule' : 'rules'}
            </Stage>
          </ol>
          <p className="mt-1 text-[14px] leading-tight text-cloud-3">B bot, H human, U unknown. Outline = ended.</p>
        </div>
      </div>
    </section>
  );
}
