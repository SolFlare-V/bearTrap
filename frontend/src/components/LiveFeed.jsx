import React, { useState } from 'react';
import { ChevronDown, ChevronRight, FilterX } from 'lucide-react';
import { stripAnsi } from '@/lib/ansi.js';

// Each kind has a coloured marker AND a word, so colour is never the only signal.
const KIND = {
  LOGIN_ATTEMPT: { dot: 'bg-fill-amber', label: 'Login attempt' },
  HTTP_PROBE: { dot: 'bg-cloud-3', label: 'HTTP probe' },
  SHELL_CMD: { dot: 'bg-fill-ok', label: 'Shell command' },
  FILE_DOWNLOAD: { dot: 'bg-fill-ai', label: 'File download' },
  PERSISTENCE: { dot: 'bg-fill-bot', label: 'Persistence' },
  CRED_USE: { dot: 'bg-fill-bot', label: 'Credential reuse' },
  CANARY_HIT: { dot: 'bg-fill-bot', label: 'Canary hit' },
  DEFENDER_ACTION: { dot: 'bg-fill-ai', label: 'Defender action' },
  LLM_PROBING: { dot: 'bg-fill-amber', label: 'Model probe blocked' },
  AI_AGENT: { dot: 'bg-fill-bot', label: 'AI agent suspected' },
};

const MILESTONE_NAME = {
  LOGIN_BYPASS: 'Bypassed portal login',
  BACKUP_FOUND: 'Found the backup folder',
  CRED_FOUND: 'Found credentials',
  SENSITIVE_READ: 'Read a sensitive file',
  BAIT_OPENED: 'Opened bait file',
  PERSISTENCE: 'Planted persistence',
  CRED_USED: 'Used stolen credentials',
  HOST_REACHED: 'Reached another host',
  PRIV_ESC: 'Escalated to root',
};

function formatTime(iso) {
  if (!iso) return '--:--:--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleTimeString('en-GB', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatSnippet(text, max = 180) {
  if (!text) return '';
  const clean = stripAnsi(text).trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max)}…`;
}

function formatDelay(ms) {
  if (!ms || ms < 300) return null; // below this it is jitter, not a tarpit stall
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms} ms`;
}

function Fact({ label, children }) {
  return (
    <span className="whitespace-nowrap text-cloud-3">
      {label} <span className="font-board text-[13.5px] text-cloud">{children}</span>
    </span>
  );
}

function MilestoneRow({ ev, isNew }) {
  const name = MILESTONE_NAME[ev.input] || ev.input;
  return (
    <article className={`flex items-center gap-4 border-b border-deck-600 bg-sig-amber/[0.12] px-5 py-3 ${isNew ? 'animate-sprung' : ''}`}>
      <time className="w-[4.5rem] shrink-0 font-board text-[13.5px] text-cloud-2">{formatTime(ev.created_at)}</time>
      <span className="inline-flex shrink-0 items-center rounded-sm bg-fill-amber px-2 py-0.5 font-boardc text-[17px] font-bold text-strip-ink">
        +{ev.points}
      </span>
      <p className="min-w-0 flex-1 text-[17px] font-semibold text-hi">
        {name}
        {ev.response && <span className="ml-3 break-all font-board text-[13.5px] font-normal text-cloud-2">{ev.response}</span>}
      </p>
      <span className="hidden shrink-0 font-board text-[13.5px] text-cloud-2 sm:inline">{ev.ip}</span>
    </article>
  );
}

export default function LiveFeed({
  events,
  sessionsById,
  selectedSessionId,
  highlightedIds,
  onClearFilter,
  onSelectSession,
}) {
  const [expandedIds, setExpandedIds] = useState(() => new Set());

  const toggleExpand = (id) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectedSession = selectedSessionId ? sessionsById[selectedSessionId] : null;
  const shown = events.filter((e) => e.type !== 'MILESTONE').length;

  return (
    <section className="flex min-h-0 min-w-0 flex-1 flex-col bg-deck-800">
      <div className="flex shrink-0 items-center justify-between gap-3 border-b border-deck-600 px-5 py-3">
        <div className="flex min-w-0 items-baseline gap-3">
          <h2 className="font-boardc text-xl font-semibold text-hi">Live Event Telemetry</h2>
          <span className="text-[15px] text-cloud-2">{shown} shown</span>
        </div>

        {selectedSessionId && (
          <div className="flex shrink-0 items-center gap-2">
            <span className="rounded-sm bg-sig-amber/15 px-2.5 py-1 font-board text-[13.5px] text-sig-amber">
              {selectedSession?.ip || selectedSessionId.slice(0, 8)}
            </span>
            <button
              type="button"
              onClick={onClearFilter}
              className="inline-flex items-center gap-1.5 rounded border border-deck-500 px-3 py-1.5 text-[15px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700"
            >
              <FilterX className="h-4 w-4" aria-hidden="true" />
              <span>All Sessions</span>
            </button>
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {events.length === 0 ? (
          <div className="flex h-full min-h-[260px] flex-col items-start justify-center px-8 sm:px-14">
            <p className="font-boardc text-3xl font-semibold text-hi">
              {selectedSessionId ? 'Nothing from this session yet.' : 'No one has touched the trap yet.'}
            </p>
            <p className="mt-2 max-w-lg text-[17px] leading-relaxed text-cloud-2">
              {selectedSessionId
                ? 'New activity from this attacker appears here as it happens.'
                : 'Logins, probes and shell commands show up here the moment they happen. Open the portal on port 8080 and sign in to see the first one.'}
            </p>
          </div>
        ) : (
          events.map((ev) => {
            const isNew = highlightedIds.has(ev.id);
            if (ev.type === 'MILESTONE') return <MilestoneRow key={ev.id} ev={ev} isNew={isNew} />;

            const session = sessionsById[ev.session_id];
            const ip = ev.ip || session?.ip || '—';
            const surface = ev.surface || session?.surface || '—';
            const source = ev.source || 'STATIC';
            const kind = KIND[ev.type] || { dot: 'bg-cloud-3', label: ev.type };
            const isExpanded = expandedIds.has(ev.id);
            const cleanResponse = ev.response ? stripAnsi(ev.response) : '';
            const snippet = formatSnippet(ev.response, 180);
            const canExpand = cleanResponse.length > 180 || cleanResponse.includes('\n');
            const delay = formatDelay(ev.delay_ms);
            const where = ev.type === 'SHELL_CMD' || surface === 'TERMINAL' ? 'Terminal' : surface === 'ADMIN_PORTAL' ? 'Portal' : surface;

            return (
              <article
                key={ev.id}
                className={`grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-4 gap-y-1 border-b border-deck-600 px-5 py-3.5 transition-colors hover:bg-deck-700/60 lg:grid-cols-[4.5rem_9.5rem_minmax(0,1fr)_auto] ${
                  isNew ? 'animate-sprung' : ''
                }`}
              >
                <time className="pt-0.5 font-board text-[13.5px] text-cloud-2">{formatTime(ev.created_at || ev.ts)}</time>

                <span className="flex items-start gap-2 pt-0.5 text-[15px] font-semibold text-hi">
                  <span className={`mt-[7px] h-2.5 w-2.5 shrink-0 rounded-full ${kind.dot}`} aria-hidden="true" />
                  {kind.label}
                </span>

                <div className="col-span-2 min-w-0 lg:col-span-1">
                  <div className="flex flex-wrap items-baseline gap-x-3 text-[15px]">
                    <button
                      type="button"
                      onClick={() => onSelectSession(ev.session_id)}
                      title="Show only this session"
                      className="inline-flex min-h-[1.75rem] items-center rounded font-board text-[14px] text-cloud underline decoration-deck-500 underline-offset-4 transition-colors hover:text-sig-amber hover:decoration-sig-amber"
                    >
                      {ip}
                    </button>
                    <span className="text-cloud-3">{where}</span>
                    {ev.mitre_id && ev.mitre_id !== 'T0000' && (
                      <span
                        title={ev.mitre_name || ev.mitre_id}
                        className="rounded-sm bg-deck-900 px-1.5 py-px font-board text-[12.5px] text-sig-amber"
                      >
                        {ev.mitre_id}
                      </span>
                    )}
                  </div>

                  <div className="mt-1.5 break-all rounded-sm bg-deck-900 px-3 py-2 font-board text-[14.5px] leading-relaxed text-hi">
                    <span className="mr-2 select-none text-sig-amber" aria-hidden="true">$</span>
                    {formatSnippet(ev.input, 2000) || <span className="italic text-cloud-3">(empty)</span>}
                  </div>

                  {snippet && (
                    <div className="mt-1.5 flex items-start gap-1.5">
                      {canExpand ? (
                        <button
                          type="button"
                          onClick={() => toggleExpand(ev.id)}
                          className="-m-1 mt-0 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded text-cloud-3 hover:text-hi"
                          aria-label={isExpanded ? 'Collapse response' : 'Expand response'}
                          aria-expanded={isExpanded}
                        >
                          {isExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                        </button>
                      ) : (
                        <span className="w-4 shrink-0" aria-hidden="true" />
                      )}
                      <pre className="flex-1 whitespace-pre-wrap break-all font-board text-[13.5px] leading-relaxed text-cloud-2">
                        {isExpanded ? cleanResponse : snippet}
                      </pre>
                    </div>
                  )}
                </div>

                <div className="col-span-2 flex flex-wrap items-start gap-x-4 gap-y-0.5 text-[14px] lg:col-span-1 lg:flex-col lg:items-end lg:text-right">
                  {source === 'LLM' && <span className="font-semibold text-sig-ai">AI answered</span>}
                  {source === 'CACHE' && <span className="text-cloud-3">Remembered</span>}
                  {ev.command_class && ev.command_class !== 'LIGHT' && <Fact label="class">{ev.command_class.toLowerCase()}</Fact>}
                  {delay && <Fact label="tarpit">{delay}</Fact>}
                  <Fact label="latency">{ev.latency_ms != null ? `${ev.latency_ms} ms` : '—'}</Fact>
                  <Fact label="gap">{ev.gap_ms != null ? `${ev.gap_ms} ms` : '—'}</Fact>
                </div>
              </article>
            );
          })
        )}
      </div>
    </section>
  );
}
