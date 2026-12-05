import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import RealityGauge from '@/components/RealityGauge.jsx';
import { AlertTriangle, Eye, ShieldAlert, ShieldCheck } from 'lucide-react';
import { formatDwell } from '@/lib/trapStats.js';
import DemoTour from '@/components/DemoTour.jsx';
import { STATIONS, buildMarkers, kpis, reachedStations, threatLevel } from '@/lib/overviewStats.js';

/**
 * Mission control: the first thing a judge or analyst sees.
 *  - a threat level with a one-line reason
 *  - four headline numbers (live attackers, time wasted, commands wasted, blocks)
 *  - the live attack map: the bait chain as one route, each live attacker a marker that slides along it
 *  - the latest few commands
 * Colours come only from the theme tokens, so it follows the light and dark themes. Motion is off under reduced motion.
 */

const WIDE_MIN = 900; // container width (px) where eleven stations still keep their labels at 13 px or more
const SLOT = 30; // px per stacked marker
const MAX_SLOTS = 4;
const ZONE_H = MAX_SLOTS * SLOT + 8; // height of the marker area above the route
const ROW_H = 48; // vertical layout: px per station

const THREAT_STYLE = {
  calm: { Icon: ShieldCheck, box: 'bg-sig-ok/15 text-sig-ok', ring: 'ring-sig-ok/40' },
  watching: { Icon: Eye, box: 'bg-sig-human/15 text-sig-human', ring: 'ring-sig-human/40' },
  elevated: { Icon: AlertTriangle, box: 'bg-sig-amber/15 text-sig-amber', ring: 'ring-sig-amber/50' },
  critical: { Icon: ShieldAlert, box: 'bg-sig-bot/15 text-sig-bot', ring: 'ring-sig-bot/60' },
};

const MARKER = {
  BOT: { letter: 'B', word: 'bot', live: 'bg-fill-ai' },
  HUM: { letter: 'H', word: 'human', live: 'bg-fill-human' },
  UNK: { letter: 'U', word: 'unclassified', live: 'bg-fill-amber' },
};

const prefersReducedMotion = () => {
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
};

/** Eases a number toward its target. Starts at 0 so the first real value counts up. */
function useCountUp(target, ms = 700) {
  const [value, setValue] = useState(0);
  const from = useRef(0);
  useEffect(() => {
    if (prefersReducedMotion() || from.current === target) {
      from.current = target;
      setValue(target);
      return undefined;
    }
    const a = from.current;
    const start = performance.now();
    let raf = 0;
    const tick = (t) => {
      const p = Math.min(1, (t - start) / ms);
      const cur = a + (target - a) * (1 - Math.pow(1 - p, 3));
      from.current = cur;
      setValue(cur);
      if (p < 1) raf = requestAnimationFrame(tick);
      else from.current = target;
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, ms]);
  return value;
}

/** Splits a trailing unit ("42 s", "3 min 5 s") into smaller text so the gap in the display font does not look like a hole. */
function Value({ text }) {
  const parts = String(text).split(' ');
  return (
    <>
      {parts.map((p, i) => (
        <span key={i} className={/^[a-z]+$/i.test(p) ? 'ml-1 text-[22px] font-semibold text-cloud-2' : ''}>
          {p}
        </span>
      ))}
    </>
  );
}

function Tile({ label, finalText, value, format, sub, accent, note }) {
  const shown = useCountUp(value);
  return (
    <div role="group" aria-label={`${label}: ${finalText}. ${sub}`} className="min-w-0 rounded-[8px] border border-deck-600 bg-deck-800 px-5 py-4">
      <p className="text-[14px] leading-tight text-cloud-3">{label}</p>
      <p aria-hidden="true" className={`font-boardc text-[44px] font-bold leading-[1.1] tabular-nums ${accent ? 'text-sig-amber' : 'text-hi'}`}>
        <Value text={format(Math.round(shown))} />
      </p>
      <p className="text-[14px] leading-snug text-cloud-2">{sub}</p>
      {note && <p className="mt-1 text-[13.5px] font-semibold leading-snug text-sig-amber">{note}</p>}
    </div>
  );
}

function ThreatPill({ threat }) {
  const st = THREAT_STYLE[threat.level];
  const Icon = st.Icon;
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1">
      <span
        role="status"
        className={`inline-flex items-center gap-2 rounded-full px-4 py-1 font-boardc text-[18px] leading-tight font-semibold ring-1 ${st.box} ${st.ring} ${
          ''
        }`}
      >
        <Icon className="h-5 w-5" aria-hidden="true" />
        <span className="text-[13.5px] font-medium uppercase tracking-wider opacity-80">Threat level</span>
        {threat.label}
      </span>
      <p className="min-w-0 text-[16px] text-cloud-2">{threat.reason}</p>
    </div>
  );
}

function MapMarker({ m, style, onSelect, selected }) {
  const meta = MARKER[m.code] || MARKER.UNK;
  const recent = !m.muted && Date.now() - m.lastActive < 20000;
  const title = `${m.ip}, ${meta.word}, depth ${m.depth}, ${m.events} events${m.muted ? ', ended or blocked' : ''}`;
  return (
    <button
      type="button"
      onClick={() => onSelect(m.id)}
      title={title}
      aria-label={title}
      aria-pressed={selected}
      style={style}
      className={`absolute z-10 inline-flex h-[26px] w-[26px] items-center justify-center rounded-sm border-2 font-boardc text-[15px] font-bold leading-none transition-[left,top,right] duration-700 ease-out motion-reduce:transition-none ${
        m.muted ? 'border-deck-500 bg-deck-800 text-cloud-3' : `border-transparent ${meta.live} text-strip-ink`
      } ${selected ? 'ring-2 ring-hi' : ''}`}
    >
      {recent && <span aria-hidden="true" className={`absolute inset-0 rounded-sm opacity-60 motion-safe:animate-ping ${meta.live}`} />}
      <span className="relative">{meta.letter}</span>
    </button>
  );
}

function AttackMap({ sessions, milestones, selectedSessionId, onSelectSession }) {
  const wrapRef = useRef(null);
  const [wide, setWide] = useState(true);
  const n = STATIONS.length;

  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el) return undefined;
    const measure = () => setWide(el.getBoundingClientRect().width >= WIDE_MIN);
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const { markers, overflow } = useMemo(() => buildMarkers(sessions, milestones), [sessions, milestones]);
  const reached = useMemo(() => reachedStations(sessions, milestones), [sessions, milestones]);
  const furthest = Math.max(...reached);
  const liveCount = sessions.filter((s) => s && !s.blocked && !s.ended_at && !s.end_reason).length;

  const summary =
    `Attack map. ${liveCount} live ${liveCount === 1 ? 'attacker' : 'attackers'}. ` +
    markers.map((m) => `${m.ip} at ${STATIONS[m.station].label}`).join('; ');

  return (
    <div ref={wrapRef} className="w-full min-w-0">
      <p className="sr-only">{summary}</p>
      {wide ? (
        <div className="relative" style={{ paddingTop: ZONE_H }} role="group" aria-label="Attack route, left to right">
          {markers.map((m) => (
            <MapMarker
              key={m.id}
              m={m}
              selected={selectedSessionId === m.id}
              onSelect={onSelectSession}
              style={{ left: `${((m.station + 0.5) / n) * 100}%`, top: ZONE_H - SLOT - m.slot * SLOT + 2, transform: 'translateX(-50%)' }}
            />
          ))}
          {Object.entries(overflow).map(([st, count]) => (
            <span
              key={`o${st}`}
              className="absolute text-[13px] font-semibold text-cloud-2"
              style={{ left: `${((Number(st) + 0.5) / n) * 100}%`, top: 0, transform: 'translateX(-50%)' }}
            >
              +{count}
            </span>
          ))}
          <div className="relative">
            <div aria-hidden="true" className="absolute top-[9px] h-[3px] rounded bg-deck-600" style={{ left: `${50 / n}%`, right: `${50 / n}%` }} />
            <div
              aria-hidden="true"
              className="absolute top-[9px] h-[3px] rounded bg-fill-amber transition-[width] duration-700 ease-out motion-reduce:transition-none"
              style={{ left: `${50 / n}%`, width: `${(furthest / n) * 100}%` }}
            />
            <ol className="relative grid" style={{ gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` }}>
              {STATIONS.map((s, i) => {
                const on = reached.has(i);
                return (
                  <li key={s.id} className="flex flex-col items-center px-0.5 text-center">
                    <span
                      aria-hidden="true"
                      className={`h-[21px] w-[21px] rounded-full border-[3px] ${on ? 'border-fill-amber bg-fill-amber' : 'border-deck-500 bg-deck-900'}`}
                    />
                    <span className={`mt-1.5 text-[13px] font-semibold leading-tight ${on ? 'text-hi' : 'text-cloud-2'}`}>{s.label}</span>
                    <span className="text-[13px] leading-tight text-cloud-3">{s.zone}</span>
                  </li>
                );
              })}
            </ol>
          </div>
        </div>
      ) : (
        <div className="relative" style={{ height: n * ROW_H }} role="group" aria-label="Attack route, top to bottom">
          <div aria-hidden="true" className="absolute w-[3px] rounded bg-deck-600" style={{ left: 17, top: ROW_H / 2, height: (n - 1) * ROW_H }} />
          <div
            aria-hidden="true"
            className="absolute w-[3px] rounded bg-fill-amber transition-[height] duration-700 ease-out motion-reduce:transition-none"
            style={{ left: 17, top: ROW_H / 2, height: furthest * ROW_H }}
          />
          <ol className="relative">
            {STATIONS.map((s, i) => {
              const on = reached.has(i);
              return (
                <li key={s.id} className="flex items-center gap-3 pl-1" style={{ height: ROW_H }}>
                  <span
                    aria-hidden="true"
                    className={`h-[21px] w-[21px] shrink-0 rounded-full border-[3px] ${on ? 'border-fill-amber bg-fill-amber' : 'border-deck-500 bg-deck-900'}`}
                  />
                  <span className="min-w-0">
                    <span className={`block text-[15px] font-semibold leading-tight ${on ? 'text-hi' : 'text-cloud-2'}`}>{s.label}</span>
                    <span className="block text-[13px] leading-tight text-cloud-3">{s.zone}</span>
                  </span>
                  {overflow[i] > 0 && <span className="ml-auto pr-2 text-[13px] font-semibold text-cloud-2">+{overflow[i]}</span>}
                </li>
              );
            })}
          </ol>
          {markers.map((m) => (
            <MapMarker
              key={m.id}
              m={m}
              selected={selectedSessionId === m.id}
              onSelect={onSelectSession}
              style={{ top: m.station * ROW_H + (ROW_H - 26) / 2, right: 8 + m.slot * SLOT }}
            />
          ))}
        </div>
      )}
      <p className="mt-2 text-[13.5px] leading-tight text-cloud-3">
        B bot, H human, U unclassified. An outlined marker is an ended or blocked session. Select a marker to watch that attacker.
      </p>
    </div>
  );
}

const EVENT_LABEL = {
  SHELL_CMD: 'Shell',
  LOGIN_ATTEMPT: 'Login',
  CANARY_HIT: 'Canary',
  CRED_USE: 'Credential',
  PERSISTENCE: 'Persistence',
  HTTP_PROBE: 'Probe',
  FILE_DOWNLOAD: 'Download',
};

const clock = (iso) => {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '';
};

function RecentActivity({ events, sessionsById, onSelectSession }) {
  const rows = useMemo(
    () =>
      (Array.isArray(events) ? events : [])
        .filter((e) => e && e.type !== 'MILESTONE' && e.type !== 'DEFENDER_ACTION')
        .sort((a, b) => new Date(b.created_at || b.ts || 0) - new Date(a.created_at || a.ts || 0))
        .slice(0, 60),
    [events],
  );
  if (rows.length === 0) return null;
  return (
    <section aria-label="Latest activity" className="min-w-0">
      <h3 className="font-boardc text-[18px] font-semibold text-hi">
        Latest activity <span className="ml-1 text-[14px] font-medium text-cloud-3">{rows.length} most recent, scroll for more</span>
      </h3>
      <ul
        tabIndex={0}
        aria-label="Latest activity list, scrollable"
        className="mt-2 max-h-[26rem] divide-y divide-deck-600/70 overflow-y-auto rounded-[8px] border border-deck-600 bg-deck-800"
      >
        {rows.map((ev) => {
          const ip = ev.ip || sessionsById[ev.session_id]?.ip || '';
          const cmd = String(ev.input ?? '').replace(/\s+/g, ' ').slice(0, 140) || '(empty)';
          return (
            <li key={ev.id}>
              <button
                type="button"
                onClick={() => onSelectSession(ev.session_id)}
                className="flex w-full min-w-0 items-baseline gap-3 px-3 py-2 text-left transition-colors hover:bg-deck-700"
              >
                <time className="w-[4.5rem] shrink-0 text-[13.5px] text-cloud-3">{clock(ev.created_at || ev.ts)}</time>
                <span className="hidden w-[7.5rem] shrink-0 truncate text-[14px] text-cloud-2 sm:inline">{ip}</span>
                <span className="w-[5.5rem] shrink-0 text-[13.5px] font-semibold text-sig-amber">{EVENT_LABEL[ev.type] || ev.type}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[13.5px] text-hi">{cmd}</span>
                {ev.mitre_id && ev.mitre_id !== 'T0000' && (
                  <span title={ev.mitre_name || ev.mitre_id} className="hidden shrink-0 rounded-sm bg-deck-700 px-1.5 py-px text-[12.5px] font-semibold text-cloud-2 md:inline">
                    {ev.mitre_id}
                  </span>
                )}
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

export default function Overview({ sessions, metrics, milestones, events, canaryAlerts, selectedSessionId, onSelectSession, onUnauthorized }) {
  const sessionsById = useMemo(() => Object.fromEntries((sessions || []).map((s) => [s.id, s])), [sessions]);
  const threat = useMemo(() => threatLevel(sessions, milestones, (canaryAlerts || []).length), [sessions, milestones, canaryAlerts]);
  const k = useMemo(() => kpis(sessions, metrics), [sessions, metrics]);

  return (
    <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden bg-deck-900 px-5 py-4">
      <div className="sticky -top-4 z-20 -mx-5 -mt-4 mb-4 border-b border-deck-600 bg-deck-900 px-5 py-2 shadow-[0_6px_10px_-8px_rgba(0,0,0,0.5)]">
        <ThreatPill threat={threat} />
      </div>

      <div>
        <DemoTour onSelectSession={onSelectSession} onUnauthorized={onUnauthorized} />
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Tile label="Live attackers" value={k.active} finalText={String(k.active)} format={String} sub={k.activeSub} />
        <Tile
          label="Attacker time wasted"
          value={k.dwellMs}
          finalText={k.dwellText}
          format={formatDwell}
          accent
          sub="Delay the trap added to replies"
        />
        <Tile
          label="Commands wasted"
          value={k.commands}
          finalText={String(k.commands)}
          format={String}
          sub={k.commands ? `Typed into a fake shell, none executed. ${k.cachePct}% from cache` : 'Typed into a fake shell, none executed'}
        />
        <Tile
          label="Blocks applied"
          value={k.blocks}
          finalText={String(k.blocks)}
          format={String}
          sub={`${k.applied} ${k.applied === 1 ? 'rule' : 'rules'} enforced, ${k.blockedSessions} ${k.blockedSessions === 1 ? 'session' : 'sessions'} blocked`}
          note={k.pending > 0 ? `${k.pending} ${k.pending === 1 ? 'rule is' : 'rules are'} waiting for approval` : null}
        />
      </div>

 <RealityGauge onUnauthorized={onUnauthorized} />

      <section aria-label="Live attack map" className="mt-6 rounded-[8px] border border-deck-600 bg-deck-800 px-5 py-4">
        <div className="mb-2 flex flex-wrap items-baseline justify-between gap-x-4">
          <h3 className="font-boardc text-[18px] font-semibold text-hi">Live attack map</h3>
          <p className="text-[14px] text-cloud-3">Each marker is an attacker on the furthest step it has reached</p>
        </div>
        {sessions.length === 0 ? (
          <div className="py-6">
            <p className="font-boardc text-[22px] font-semibold text-hi">Waiting for an attacker.</p>
            <p className="mt-1 text-[16px] leading-relaxed text-cloud-2">
              Press Start demo above, open the portal on port 8080 and sign in, or run the attacker simulator. Markers appear here and slide along the route as the attacker goes deeper.
            </p>
          </div>
        ) : (
          <AttackMap sessions={sessions} milestones={milestones} selectedSessionId={selectedSessionId} onSelectSession={onSelectSession} />
        )}
      </section>

      <div className="mt-6">
        <RecentActivity events={events} sessionsById={sessionsById} onSelectSession={onSelectSession} />
      </div>
    </div>
  );
}
