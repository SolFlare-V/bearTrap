import React, { useEffect, useMemo, useRef } from 'react';
import { Terminal } from 'lucide-react';
import { stripAnsi } from '@/lib/ansi.js';

/**
 * Mirror of what the attacker sees in the fake terminal: each command they typed and the reply the trap gave.
 * Read only. Shows the latest commands of the watched session (or the newest session when none is selected).
 */

const MAX_LINES = 60;
const MAX_REPLY = 600;

export default function TerminalMirror({ events, session }) {
  const endRef = useRef(null);
  const rows = useMemo(
    () =>
      (Array.isArray(events) ? events : [])
        .filter((e) => e && e.type === 'SHELL_CMD' && (!session || e.session_id === session.id))
        .sort((a, b) => new Date(a.created_at || a.ts || 0) - new Date(b.created_at || b.ts || 0))
        .slice(-MAX_LINES),
    [events, session],
  );

  useEffect(() => {
    try {
      endRef.current?.scrollIntoView({ block: 'nearest' });
    } catch {
      /* non-critical */
    }
  }, [rows.length]);

  return (
    <section aria-label="Terminal mirror" className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-[8px] border border-deck-600 bg-deck-900">
      <header className="flex items-center gap-2 border-b border-deck-600 px-3 py-2">
        <Terminal className="h-4 w-4 text-cloud-3" aria-hidden="true" />
        <h3 className="font-boardc text-[16px] font-semibold text-hi">What the attacker sees</h3>
        <span className="ml-auto text-[13px] text-cloud-3">{session ? session.ip : 'no session'}</span>
      </header>
      <div className="min-h-[8rem] flex-1 overflow-y-auto px-3 py-2 font-mono text-[13.5px] leading-relaxed" role="log" aria-live="off" tabIndex={0}>
        {rows.length === 0 ? (
          <p className="font-sans text-[14px] text-cloud-3">
            No shell commands yet. When an attacker opens the web terminal, their commands and the trap&apos;s replies appear here as they see them.
          </p>
        ) : (
          rows.map((ev) => {
            const reply = stripAnsi(ev.response).slice(0, MAX_REPLY);
            return (
              <div key={ev.id} className="mb-2">
                <p className="break-all text-hi">
                  <span className="text-sig-ok">$</span> {String(ev.input ?? '').slice(0, 300)}
                </p>
                {reply && <pre className="whitespace-pre-wrap break-words text-cloud-2">{reply}</pre>}
              </div>
            );
          })
        )}
        <div ref={endRef} />
      </div>
    </section>
  );
}
