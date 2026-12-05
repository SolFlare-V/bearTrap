import React from 'react';

const TONE = {
  high: 'bg-fill-bot text-strip-ink',
  mid: 'bg-fill-amber text-strip-ink',
  low: 'bg-fill-ok text-strip-ink',
  neutral: 'bg-deck-600 text-cloud',
};

/** Small badge for the session's inferred intent (from intentView). Text carries the meaning, colour only reinforces it. */
export default function IntentBadge({ intent }) {
  if (!intent?.label) return null;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-sm px-2 py-0.5 text-[13px] font-bold ${TONE[intent.tone] || TONE.neutral}`}>
      {intent.label}
      {intent.score != null && <span className="font-board font-semibold">{intent.score}/100</span>}
    </span>
  );
}
