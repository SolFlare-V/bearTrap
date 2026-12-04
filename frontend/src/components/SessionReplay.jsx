import React, { useEffect, useState } from 'react';
import { Pause, Play, RotateCcw, SkipBack, SkipForward } from 'lucide-react';
import { stripAnsi } from '@/lib/ansi.js';

const FETCH_OPTS = { credentials: 'same-origin' };

function formatOffset(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(m).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
}

/**
 * Session Replay timeline scrubber with play/pause, speed controls, and MITRE chips.
 */
export default function SessionReplay({ session, onUnauthorized }) {
  const [events, setEvents] = useState([]);
  const [cursor, setCursor] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!session?.id) {
      setEvents([]);
      setCursor(0);
      setPlaying(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setPlaying(false);
    fetch(`/api/sessions/${session.id}/replay`, FETCH_OPTS)
      .then(async (res) => {
        if (res.status === 401) {
          onUnauthorized?.();
          return null;
        }
        return res.ok ? res.json() : null;
      })
      .then((data) => {
        if (cancelled || !data) return;
        const list = Array.isArray(data.events) ? data.events : [];
        setEvents(list);
        setCursor(list.length > 0 ? list.length - 1 : 0);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [session?.id, onUnauthorized]);

  useEffect(() => {
    if (!playing || events.length === 0) return;
    if (cursor >= events.length - 1) {
      setPlaying(false);
      return;
    }
    const baseMs = 950;
    const timer = setTimeout(() => {
      setCursor((c) => Math.min(events.length - 1, c + 1));
    }, Math.max(150, Math.round(baseMs / speed)));
    return () => clearTimeout(timer);
  }, [playing, cursor, speed, events.length]);

  if (!session) {
    return (
      <div className="flex flex-1 items-center justify-center bg-deck-800 p-8 text-cloud-2">
        Select a session strip to replay its timeline.
      </div>
    );
  }

  if (loading && events.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center bg-deck-800 p-8 text-cloud-2">
        Loading session replay…
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center bg-deck-800 p-8 text-cloud-2">
        No recorded events to replay for this session yet.
      </div>
    );
  }

  const startTs = new Date(events[0].created_at).getTime() || 0;
  const shown = events.slice(0, cursor + 1);
  const current = events[cursor];
  const curOffset = Math.max(0, (new Date(current.created_at).getTime() || startTs) - startTs);

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-deck-800">
      {/* Scrubber controls */}
      <div className="shrink-0 border-b border-deck-600 bg-deck-900/70 px-5 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                setCursor(0);
              }}
              aria-label="Restart replay"
              className="rounded border border-deck-500 p-1.5 text-cloud-2 hover:border-cloud-3 hover:bg-deck-700 hover:text-hi"
            >
              <RotateCcw className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                setCursor((c) => Math.max(0, c - 1));
              }}
              aria-label="Previous step"
              className="rounded border border-deck-500 p-1.5 text-cloud-2 hover:border-cloud-3 hover:bg-deck-700 hover:text-hi"
            >
              <SkipBack className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={() => {
                if (!playing && cursor >= events.length - 1) setCursor(0);
                setPlaying((p) => !p);
              }}
              className="inline-flex items-center gap-1.5 rounded bg-fill-amber px-3 py-1.5 text-[14.5px] font-bold text-strip-ink hover:brightness-110"
            >
              {playing ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
              {playing ? 'Pause' : 'Play'}
            </button>
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                setCursor((c) => Math.min(events.length - 1, c + 1));
              }}
              aria-label="Next step"
              className="rounded border border-deck-500 p-1.5 text-cloud-2 hover:border-cloud-3 hover:bg-deck-700 hover:text-hi"
            >
              <SkipForward className="h-4 w-4" />
            </button>
          </div>

          <div className="flex items-center gap-3 text-[14px]">
            <span className="font-board text-cloud">
              Step {cursor + 1} / {events.length} · +{formatOffset(curOffset)}
            </span>
            <div className="flex rounded border border-deck-600 bg-deck-800 p-0.5">
              {[1, 2, 4].map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSpeed(s)}
                  className={`min-h-[1.75rem] min-w-[2rem] rounded-sm px-2.5 py-1 text-[13px] font-semibold ${
                    speed === s ? 'bg-fill-amber text-strip-ink' : 'text-cloud-2 hover:text-hi'
                  }`}
                >
                  {s}x
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="mt-3 flex items-center gap-3">
          <input
            type="range"
            min={0}
            max={Math.max(0, events.length - 1)}
            value={cursor}
            onChange={(e) => {
              setPlaying(false);
              setCursor(Number(e.target.value));
            }}
            aria-label="Replay timeline scrubber"
            className="h-6 w-full accent-sig-amber"
          />
        </div>

        {/* MITRE chips for current step */}
        <div className="mt-2 flex flex-wrap items-center gap-2 text-[13.5px]">
          <span className="rounded-sm bg-deck-700 px-2 py-0.5 font-board text-cloud">{current.type}</span>
          {current.mitre_id && (
            <span className="rounded-sm bg-sig-amber/15 px-2 py-0.5 font-board text-sig-amber">
              {current.mitre_id} · {current.mitre_name}
            </span>
          )}
          {current.delay_ms >= 300 && (
            <span className="text-cloud-2">Tarpit: {(current.delay_ms / 1000).toFixed(1)} s</span>
          )}
        </div>
      </div>

      {/* Transcript viewport */}
      <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto bg-deck-900 p-5 font-board text-[13.5px]">
        {shown.map((ev, idx) => {
          const offset = Math.max(0, (new Date(ev.created_at).getTime() || startTs) - startTs);
          const isCurrent = idx === cursor;
          return (
            <div
              key={ev.id}
              onClick={() => {
                setPlaying(false);
                setCursor(idx);
              }}
              className={`cursor-pointer rounded border px-3.5 py-2.5 transition-colors ${
                isCurrent ? 'border-sig-amber bg-deck-800' : 'border-deck-700 bg-deck-800/40 hover:border-deck-500'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px] text-cloud-3">
                <span>+{formatOffset(offset)} · {ev.type}</span>
                <div className="flex items-center gap-2">
                  {ev.mitre_id && <span className="text-sig-amber">{ev.mitre_id}</span>}
                  {ev.source && <span>{ev.source}</span>}
                </div>
              </div>
              <div className="mt-1 break-all text-hi">
                <span className="mr-2 text-sig-amber">$</span>
                {ev.input}
              </div>
              {ev.response && (
                <pre className="mt-1 whitespace-pre-wrap break-all text-cloud-2">{stripAnsi(ev.response)}</pre>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

