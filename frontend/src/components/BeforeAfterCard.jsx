import React from 'react';
import { ArrowRight, ShieldCheck } from 'lucide-react';
import { beforeAfterCards } from '@/lib/demoInsights.js';

/**
 * "Same attack, before and after": the gateway's replies to one sample attack request, without and with the rule.
 * Built from the engine's own 'verified' messages. Shows nothing but a short hint until one arrives.
 */
export default function BeforeAfterCard({ verified = [] }) {
  const cards = beforeAfterCards(verified);
  return (
    <section aria-label="Same attack, before and after" className="mt-4 border-t border-deck-600 pt-3">
      <p className="text-[13px] font-medium uppercase tracking-wide text-cloud-3">Same attack, before and after</p>
      {cards.length === 0 ? (
        <p className="mt-1 text-[15px] text-cloud-2">When a rule is checked at the gateway, the same sample attack is shown here with and without it.</p>
      ) : (
        <ul className="mt-2 grid gap-3 lg:grid-cols-2">
          {cards.slice(0, 4).map((c) => (
            <li key={`${c.ruleId}-${c.before}-${c.after}`} className="rounded border border-deck-600 bg-deck-800 p-3">
              <p className="flex flex-wrap items-center gap-2 text-[14.5px] text-cloud">
                <ShieldCheck className="h-4 w-4 text-sig-ok" aria-hidden="true" />
                <span className="font-board font-semibold text-sig-amber">{c.attack}</span>
                {c.ruleId != null && <span className="text-cloud-3">rule #{c.ruleId}</span>}
              </p>
              <div className="mt-2 grid grid-cols-[1fr_auto_1fr] items-stretch gap-2">
                <div className="rounded-sm border border-sig-bot/50 bg-sig-bot/10 px-3 py-2">
                  <p className="text-[12.5px] uppercase tracking-wide text-cloud-3">Before the rule</p>
                  <p className="font-boardc text-xl font-bold text-sig-bot">{c.beforeLabel}</p>
                </div>
                <ArrowRight className="self-center h-5 w-5 text-cloud-3" aria-hidden="true" />
                <div className={`rounded-sm border px-3 py-2 ${c.blocked ? 'border-sig-ok/60 bg-sig-ok/10 bt-ba-in motion-reduce:animate-none' : 'border-deck-500 bg-deck-700'}`}>
                  <p className="text-[12.5px] uppercase tracking-wide text-cloud-3">With the rule</p>
                  <p className={`font-boardc text-xl font-bold ${c.blocked ? 'text-sig-ok' : 'text-hi'}`}>{c.afterLabel}</p>
                </div>
              </div>
              {c.message && <p className="mt-2 text-[13.5px] text-cloud-2">{c.message}</p>}
              <p className="sr-only">{`Before the rule: ${c.beforeLabel}. With the rule: ${c.afterLabel}.`}</p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
