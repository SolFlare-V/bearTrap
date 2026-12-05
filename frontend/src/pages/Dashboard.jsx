import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, Check, FileSearch, FileText, History, LayoutDashboard, MonitorPlay, Network, ShieldAlert } from 'lucide-react';
import LiveFeed from '@/components/LiveFeed.jsx';
import SessionStrip from '@/components/SessionStrip.jsx';
import DescentTrack from '@/components/DescentTrack.jsx';
import CanaryAlert from '@/components/CanaryAlert.jsx';
import AttackerDossier from '@/components/AttackerDossier.jsx';
import SessionReplay from '@/components/SessionReplay.jsx';
import VaccinePanel from '@/components/VaccinePanel.jsx';
import FincoreRouter from '@/components/FincoreRouter.jsx';
import InvestigationView from '@/components/InvestigationView.jsx';
import CaseFile from '@/components/CaseFile.jsx';
import TrapLayout from '@/components/TrapLayout.jsx';
import Overview from '@/components/Overview.jsx';
import StoryLine from '@/components/StoryLine.jsx';
import TerminalMirror from '@/components/TerminalMirror.jsx';
import ViewBoundary from '@/components/ViewBoundary.jsx';
import DemoSplit from '@/components/DemoSplit.jsx';
import IntentBadge from '@/components/IntentBadge.jsx';
import { intentView, returningNote } from '@/lib/demoInsights.js';
import DashboardHeader from '@/components/DashboardHeader.jsx';
import { formatRelativeTime, normalizeEventsPayload, normalizeSessionsPayload, readHash, sortSessionsDesc } from '@/lib/dashboardState.js';
import { isMuted } from '@/lib/trapStats.js';

const MAX_EVENTS = 400;
const MAX_SEEN_IDS = 5000;
const FETCH_OPTS = { credentials: 'same-origin' };

const VIEW_GROUPS = [
  { label: 'Watch', tabs: [{ id: 'overview', label: 'Overview', icon: LayoutDashboard }, { id: 'feed', label: 'Live Feed', icon: Activity }, { id: 'demo', label: 'Demo', icon: MonitorPlay }] },
  {
    label: 'Investigate',
    tabs: [
      { id: 'investigation', label: 'Investigation', icon: Network },
      { id: 'dossier', label: 'Dossier & Actions', icon: FileSearch },
      { id: 'replay', label: 'Session Replay', icon: History },
    ],
  },
  { label: 'Report', tabs: [{ id: 'case', label: 'Case File', icon: FileText }] },
  { label: 'Defend', tabs: [{ id: 'vaccines', label: 'Vaccination & Metrics', icon: ShieldAlert }] },
];

export default function Dashboard({ onUnauthorized, onSignOut }) {
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState(false);
  const [sessions, setSessions] = useState([]);
  const [events, setEvents] = useState([]);
  const [selectedSessionId, setSelectedSessionId] = useState(() => readHash().sid);
  const [wsState, setWsState] = useState('RECONNECTING'); // LIVE | RECONNECTING
  const [highlightedIds, setHighlightedIds] = useState(() => new Set());
  const [, setClockTick] = useState(0);
  const [milestones, setMilestones] = useState({}); // session id -> [{kind, detail, points}]
  const [acked, setAcked] = useState({}); // session id -> event count already acknowledged
  const [loaded, setLoaded] = useState(false);
  const [hashTick, setHashTick] = useState(0);
  const [activeTab, setActiveTab] = useState(() => readHash().tab || 'overview'); // overview | feed | investigation | dossier | replay | case | vaccines
  const [rules, setRules] = useState([]);
  const [metrics, setMetrics] = useState(null);
  const [canaryAlerts, setCanaryAlerts] = useState([]);
  const [defenceToast, setDefenceToast] = useState(null);
  const [profiles, setProfiles] = useState({}); // session id -> { actor, confidence, reason }
  const [verified, setVerified] = useState([]); // 'verified' defence_activity payloads, newest first
  const [focusDetail, setFocusDetail] = useState(null); // { id, body } of GET /api/sessions/{id} for the focused session
  const dismissedAlertsRef = useRef(new Set());
  const ackInitRef = useRef(false);

  const highlightTimersRef = useRef(new Map());
  const seenEventIdsRef = useRef(new Set());
  const eventsRef = useRef([]);
  const unauthorizedRef = useRef(false);
  const onUnauthorizedRef = useRef(onUnauthorized);
  onUnauthorizedRef.current = onUnauthorized;

  useEffect(() => {
    eventsRef.current = events;
  }, [events]);

  const handleUnauthorized = useCallback(() => {
    if (unauthorizedRef.current) return;
    unauthorizedRef.current = true;
    if (onUnauthorizedRef.current) onUnauthorizedRef.current();
  }, []);

  const trackSeenId = useCallback((id) => {
    const seen = seenEventIdsRef.current;
    seen.add(id);
    if (seen.size > MAX_SEEN_IDS) {
      const rebuilt = new Set();
      for (const e of eventsRef.current) {
        if (e.id != null) rebuilt.add(e.id);
      }
      rebuilt.add(id);
      seenEventIdsRef.current = rebuilt;
    }
  }, []);

  const markHighlighted = useCallback((eventId) => {
    setHighlightedIds((prev) => {
      const next = new Set(prev);
      next.add(eventId);
      return next;
    });
    const existing = highlightTimersRef.current.get(eventId);
    if (existing) clearTimeout(existing);
    const timer = setTimeout(() => {
      setHighlightedIds((prev) => {
        if (!prev.has(eventId)) return prev;
        const next = new Set(prev);
        next.delete(eventId);
        return next;
      });
      highlightTimersRef.current.delete(eventId);
    }, 2400);
    highlightTimersRef.current.set(eventId, timer);
  }, []);

  const fetchHealth = useCallback(async () => {
    try {
      const res = await fetch('/api/health', FETCH_OPTS);
      if (res.status === 401) {
        handleUnauthorized();
        return;
      }
      const data = await res.json().catch(() => null);
      if (data && typeof data === 'object') {
        setHealth(data);
        setHealthError(false);
      } else {
        setHealthError(true);
      }
    } catch {
      setHealthError(true);
    }
  }, [handleUnauthorized]);

  const fetchInitialState = useCallback(async () => {
    const [sessionsRes, eventsRes, rulesRes, metricsRes, canariesRes] = await Promise.allSettled([
      fetch('/api/sessions', FETCH_OPTS),
      fetch('/api/events', FETCH_OPTS),
      fetch('/api/rules', FETCH_OPTS),
      fetch('/api/metrics', FETCH_OPTS),
      fetch('/api/canaries', FETCH_OPTS),
    ]);

    if (
      (sessionsRes.status === 'fulfilled' && sessionsRes.value.status === 401) ||
      (eventsRes.status === 'fulfilled' && eventsRes.value.status === 401)
    ) {
      handleUnauthorized();
      return;
    }

    if (sessionsRes.status === 'fulfilled' && sessionsRes.value.ok) {
      const sData = await sessionsRes.value.json().catch(() => []);
      const incoming = normalizeSessionsPayload(sData);
      setSessions((prev) => {
        const byId = new Map(prev.map((s) => [s.id, s]));
        for (const s of incoming) {
          const cur = byId.get(s.id);
          if (!cur) {
            byId.set(s.id, s);
          } else {
            const curTs = new Date(cur.last_active_at || cur.started_at || 0).getTime();
            const incTs = new Date(s.last_active_at || s.started_at || 0).getTime();
            byId.set(s.id, {
              ...(incTs >= curTs ? cur : s),
              ...(incTs >= curTs ? s : cur),
              event_count: Math.max(cur.event_count ?? 0, s.event_count ?? 0),
            });
          }
        }
        return sortSessionsDesc(Array.from(byId.values()));
      });
    }

    if (eventsRes.status === 'fulfilled' && eventsRes.value.ok) {
      const eData = await eventsRes.value.json().catch(() => []);
      const incoming = normalizeEventsPayload(eData);
      setEvents((prev) => {
        const byId = new Map(prev.map((e) => [e.id, e]));
        for (const ev of incoming) {
          if (ev.id != null) {
            trackSeenId(ev.id);
            if (!byId.has(ev.id)) {
              byId.set(ev.id, ev);
            }
          }
        }
        return Array.from(byId.values())
          .sort((a, b) => {
            if (typeof a.id === 'number' && typeof b.id === 'number') return b.id - a.id;
            return new Date(b.created_at || 0).getTime() - new Date(a.created_at || 0).getTime();
          })
          .slice(0, MAX_EVENTS);
      });
    }

    try {
      const mRes = await fetch('/api/milestones', FETCH_OPTS);
      if (mRes.ok) {
        const mData = await mRes.json().catch(() => null);
        const list = Array.isArray(mData?.milestones) ? mData.milestones : [];
        setMilestones((prev) => {
          const next = { ...prev };
          for (const m of list) {
            const arr = next[m.session_id] ? [...next[m.session_id]] : [];
            if (!arr.some((x) => x.kind === m.kind && x.detail === m.detail)) arr.push(m);
            next[m.session_id] = arr;
          }
          return next;
        });
      }
    } catch {
      // the track simply stays empty until the next refresh
    }

    if (rulesRes.status === 'fulfilled' && rulesRes.value.ok) {
      const rData = await rulesRes.value.json().catch(() => null);
      if (Array.isArray(rData?.rules)) setRules(rData.rules);
    }
    if (metricsRes.status === 'fulfilled' && metricsRes.value.ok) {
      const mtData = await metricsRes.value.json().catch(() => null);
      if (mtData && typeof mtData === 'object') setMetrics(mtData);
    }
    if (canariesRes.status === 'fulfilled' && canariesRes.value.ok) {
      const cData = await canariesRes.value.json().catch(() => null);
      const triggered = (cData?.canaries || []).filter((c) => c.triggered);
      if (triggered.length > 0) {
        setCanaryAlerts((prev) => {
          const byKey = new Map(prev.map((a) => [a.alertId, a]));
          for (const c of triggered) {
            const alertId = `${c.id}:${c.hit_count || 1}`;
            if (!dismissedAlertsRef.current.has(alertId) && !byKey.has(alertId)) {
              byKey.set(alertId, {
                alertId,
                canary: c,
                session_id: c.session_id,
                ip: c.hit_ip,
                user_agent: c.hit_ua,
                message: `${c.kind} canary triggered: ${c.filename} (${c.placement || ''})`,
              });
            }
          }
          return Array.from(byKey.values());
        });
      }
    }
    setLoaded(true);
  }, [handleUnauthorized, trackSeenId]);

  useEffect(() => {
    const highlightTimers = highlightTimersRef.current;
    fetchHealth();
    fetchInitialState();

    const healthInterval = setInterval(fetchHealth, 15000);
    const clockInterval = setInterval(() => setClockTick((t) => t + 1), 10000);

    return () => {
      clearInterval(healthInterval);
      clearInterval(clockInterval);
      highlightTimers.forEach((timer) => clearTimeout(timer));
      highlightTimers.clear();
    };
  }, [fetchHealth, fetchInitialState]);

  useEffect(() => {
    let cancelled = false;
    let ws = null;
    let retryTimer = null;
    let attempt = 0;
    let everOpened = false;

    const connect = () => {
      if (cancelled) return;
      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${wsProto}//${window.location.host}/ws/dashboard`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        if (cancelled) {
          ws.close();
          return;
        }
        attempt = 0;
        everOpened = true;
        setWsState('LIVE');
        fetchInitialState();
      };

      ws.onmessage = (msgEvent) => {
        if (cancelled) return;
        let msg;
        try {
          msg = JSON.parse(msgEvent.data);
        } catch {
          return;
        }
        if (!msg || typeof msg !== 'object') return;

        if (msg.type === 'session_created') {
          const payload = msg.payload || {};
          const sid = payload.id || msg.session_id;
          if (!sid) return;
          setSessions((prev) => {
            const idx = prev.findIndex((s) => s.id === sid);
            const nextSession = {
              id: sid,
              ip: payload.ip || '—',
              user_agent: payload.user_agent || '',
              surface: payload.surface || 'ADMIN_PORTAL',
              actor: payload.actor || 'UNKNOWN',
              depth: payload.depth ?? 0,
              blocked: Boolean(payload.blocked),
              started_at: payload.started_at || msg.ts,
              last_active_at: payload.last_active_at || msg.ts,
              event_count: payload.event_count ?? 0,
              ...payload,
            };
            if (idx === -1) {
              return sortSessionsDesc([nextSession, ...prev]);
            }
            const copy = [...prev];
            copy[idx] = { ...copy[idx], ...nextSession };
            return sortSessionsDesc(copy);
          });
          return;
        }

        if (msg.type === 'milestone') {
          const m = msg.payload || {};
          const sid = msg.session_id || m.session_id;
          if (!sid) return;
          const ts = msg.ts || new Date().toISOString();
          const evId = `ms-${sid}-${m.kind}`;
          setEvents((prev) =>
            prev.some((e) => e.id === evId)
              ? prev
              : [
                  {
                    id: evId,
                    session_id: sid,
                    type: 'MILESTONE',
                    input: m.kind || '',
                    response: m.detail || '',
                    points: m.points ?? 0,
                    depth: m.depth,
                    source: 'STATIC',
                    created_at: ts,
                    ip: m.ip,
                  },
                  ...prev,
                ].slice(0, MAX_EVENTS),
          );
          markHighlighted(evId);
          setMilestones((prev) => {
            const arr = prev[sid] || [];
            if (arr.some((x) => x.kind === m.kind && x.detail === m.detail)) return prev;
            return { ...prev, [sid]: [...arr, { kind: m.kind, detail: m.detail, points: m.points }] };
          });
          setSessions((prev) => prev.map((s) => (s.id === sid ? { ...s, depth: m.depth ?? s.depth } : s)));
          return;
        }

        if (msg.type === 'returning_visitor') {
          const v = msg.payload || {};
          const sid = msg.session_id;
          if (!sid) return;
          setSessions((prev) => prev.map((s) => (s.id === sid ? { ...s, visits: v.visits } : s)));
          return;
        }

        if (msg.type === 'profile_updated') {
          const p = msg.payload || {};
          const sid = msg.session_id;
          if (!sid) return;
          setProfiles((prev) => ({ ...prev, [sid]: p }));
          if (p.actor) {
            setSessions((prev) => prev.map((s) => (s.id === sid ? { ...s, actor: p.actor } : s)));
          }
          return;
        }

        if (msg.type === 'session_updated') {
          const upd = msg.payload || {};
          const sid = upd.id || msg.session_id;
          if (!sid) return;
          setSessions((prev) => prev.map((s) => (s.id === sid ? { ...s, ...upd } : s)));
          return;
        }

        if (msg.type === 'rule_created' || msg.type === 'rule_updated') {
          const rule = msg.payload || {};
          if (!rule.id) return;
          setRules((prev) => {
            const idx = prev.findIndex((r) => r.id === rule.id);
            if (idx === -1) return [rule, ...prev];
            const copy = [...prev];
            copy[idx] = rule;
            return copy;
          });
          fetch('/api/metrics', FETCH_OPTS).then((r) => (r.ok ? r.json() : null)).then((d) => d && setMetrics(d)).catch(() => {});
          return;
        }

        if (msg.type === 'defence_activity') {
          const p = msg.payload || {};
          const r = p.rule || {};
          if (p.kind === 'verified') setVerified((prev) => [p, ...prev].slice(0, 20));
          setDefenceToast({
            id: `${r.id}-${p.kind}-${Date.now()}`,
            text: p.kind === 'verified' ? p.message : p.kind === 'auto_apply' ? `Rule auto-applied: ${r.attack} (#${r.id}). Undo is on the Vaccines tab.` : `Rule #${r.id} expired and was removed.`,
          });
          return;
        }

        if (msg.type === 'canary_alert') {
          const p = msg.payload || {};
          const c = p.canary || {};
          const alertId = `${c.id || Date.now()}:${c.hit_count || 1}`;
          if (!dismissedAlertsRef.current.has(alertId)) {
            setCanaryAlerts((prev) => [
              {
                alertId,
                canary: c,
                session_id: msg.session_id || c.session_id,
                ip: p.ip || c.hit_ip,
                user_agent: p.user_agent || c.hit_ua,
                message: p.message,
              },
              ...prev.filter((a) => a.alertId !== alertId),
            ]);
          }
          fetch('/api/metrics', FETCH_OPTS).then((r) => (r.ok ? r.json() : null)).then((d) => d && setMetrics(d)).catch(() => {});
          return;
        }

        if (msg.type === 'event') {
          const payload = msg.payload || {};
          const sid = payload.session_id || msg.session_id;
          const evId =
            payload.id ?? `${sid || 'unknown'}-${msg.ts || Date.now()}-${Math.random()}`;
          const evCreatedAt = payload.created_at || msg.ts || new Date().toISOString();

          const normalized = {
            id: evId,
            session_id: sid,
            type: payload.type || 'EVENT',
            input: payload.input ?? '',
            response: payload.response ?? '',
            source: payload.source || 'STATIC',
            latency_ms: payload.latency_ms ?? null,
            command_class: payload.command_class ?? null,
            delay_ms: payload.delay_ms ?? null,
            mitre_id: payload.mitre_id ?? null,
            mitre_name: payload.mitre_name ?? null,
            gap_ms: payload.gap_ms ?? null,
            created_at: evCreatedAt,
            ip: payload.ip,
            surface: payload.surface,
            actor: payload.actor,
          };

          const isDuplicate = payload.id != null && seenEventIdsRef.current.has(payload.id);
          if (payload.id != null) {
            trackSeenId(payload.id);
          }

          if (!isDuplicate) {
            setEvents((prev) => [normalized, ...prev].slice(0, MAX_EVENTS));
            markHighlighted(evId);

            if (sid) {
              setSessions((prev) => {
                const idx = prev.findIndex((s) => s.id === sid);
                if (idx === -1) {
                  const synthetic = {
                    id: sid,
                    ip: payload.ip || '—',
                    surface: payload.surface || 'ADMIN_PORTAL',
                    actor: payload.actor || 'UNKNOWN',
                    depth: payload.depth ?? 0,
                    blocked: Boolean(payload.blocked),
                    started_at: evCreatedAt,
                    last_active_at: evCreatedAt,
                    event_count: 1,
                  };
                  return sortSessionsDesc([synthetic, ...prev]);
                }
                const copy = [...prev];
                const existing = copy[idx];
                copy[idx] = {
                  ...existing,
                  ip: payload.ip || existing.ip,
                  surface: payload.surface || existing.surface,
                  actor: payload.actor || existing.actor,
                  depth: payload.depth ?? existing.depth,
                  blocked: payload.blocked ?? existing.blocked,
                  last_active_at: evCreatedAt,
                  event_count: (existing.event_count ?? 0) + 1,
                };
                return sortSessionsDesc(copy);
              });
            }
          }
        }
      };

      ws.onclose = async () => {
        if (cancelled) return;
        setWsState('RECONNECTING');
        if (!everOpened) {
          try {
            const me = await fetch('/api/auth/me', FETCH_OPTS);
            if (cancelled) return;
            if (me.status === 401) {
              handleUnauthorized();
              return;
            }
          } catch {
            if (cancelled) return;
          }
        }
        const delay = Math.min(1000 * 2 ** attempt, 15000);
        attempt += 1;
        retryTimer = setTimeout(connect, delay);
      };

      ws.onerror = () => {
        // Closed event triggers reconnect
      };
    };

    connect();

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (ws) ws.close();
    };
  }, [fetchInitialState, markHighlighted, handleUnauthorized, trackSeenId]);

  // Keep the address bar in step with the view (replaceState: no history spam) and follow manual hash edits.
  useEffect(() => {
    try {
      const next = `#view=${activeTab}${selectedSessionId ? `&s=${selectedSessionId}` : ''}`;
      if (window.location.hash !== next) window.history.replaceState(null, '', next);
    } catch {
      // address bar not writable (sandboxed frame): the dashboard still works
    }
  }, [activeTab, selectedSessionId, hashTick]);

  useEffect(() => {
    const onHash = () => {
      const { tab, sid } = readHash();
      if (tab) setActiveTab(tab);
      setSelectedSessionId(sid);
      setHashTick((n) => n + 1); // an invalid hash is rewritten to the view actually shown
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const sessionsById = useMemo(() => {
    const map = {};
    for (const s of sessions) {
      map[s.id] = s;
    }
    return map;
  }, [sessions]);

  const visibleEvents = useMemo(() => {
    if (!selectedSessionId) return events;
    return events.filter((ev) => ev.session_id === selectedSessionId);
  }, [events, selectedSessionId]);

  // A deep link to a session that is not in the list (old, deleted, mistyped) falls back to "all sessions" instead of
  // showing another attacker under the wrong id.
  useEffect(() => {
    if (loaded && selectedSessionId && sessions.length > 0 && !sessionsById[selectedSessionId]) setSelectedSessionId(null);
  }, [loaded, selectedSessionId, sessions, sessionsById]);

  // Keep the active tab visible when the tab strip has to scroll (narrow windows, deep links).
  useEffect(() => {
    try {
      const el = document.querySelector('nav[aria-label="Defender views"] [aria-current="page"]');
      if (el && el.scrollIntoView) el.scrollIntoView({ inline: 'nearest', block: 'nearest' });
    } catch {
      // purely cosmetic
    }
  }, [activeTab]);

  const handleToggleSession = useCallback((sessionId) => {
    setSelectedSessionId((prev) => (prev === sessionId ? null : sessionId));
  }, []);

  const aiName = health?.llm?.configured ? health.llm.provider : null;
  const eventCount = useMemo(() => events.filter((e) => e.type !== 'MILESTONE').length, [events]);

  // Existing sessions count as acknowledged on first load, so only activity that arrives afterwards cocks a strip.
  useEffect(() => {
    if (loaded && !ackInitRef.current) {
      ackInitRef.current = true;
      setAcked(Object.fromEntries(sessions.map((x) => [x.id, x.event_count ?? 0])));
    }
  }, [loaded, sessions]);

  const isCocked = useCallback(
    (x) => loaded && ackInitRef.current && (acked[x.id] ?? -1) < (x.event_count ?? 0),
    [acked, loaded],
  );

  // Watching a session acknowledges it, including everything that arrives while you watch.
  const selectedCount = selectedSessionId ? sessionsById[selectedSessionId]?.event_count : undefined;
  useEffect(() => {
    if (selectedSessionId && selectedCount != null) {
      setAcked((prev) => (prev[selectedSessionId] === selectedCount ? prev : { ...prev, [selectedSessionId]: selectedCount }));
    }
  }, [selectedSessionId, selectedCount]);

  const cockedCount = sessions.filter(isCocked).length;
  const acknowledgeAll = () => setAcked(Object.fromEntries(sessions.map((x) => [x.id, x.event_count ?? 0])));

  const [showEnded, setShowEnded] = useState(false);
  const [focusOpen, setFocusOpen] = useState(true);
  const [sessionsOpen, setSessionsOpen] = useState(false); // phones and tablets: the list is a drawer
  const liveSessions = useMemo(() => sessions.filter((x) => !isMuted(x) || x.id === selectedSessionId), [sessions, selectedSessionId]);
  const endedSessions = useMemo(() => sessions.filter((x) => isMuted(x) && x.id !== selectedSessionId), [sessions, selectedSessionId]);
  const renderStrip = (x) => (
    <SessionStrip
      key={x.id}
      session={x}
      selected={selectedSessionId === x.id}
      cocked={isCocked(x) && selectedSessionId !== x.id}
      onSelect={() => handleToggleSession(x.id)}
      age={formatRelativeTime(x.last_active_at || x.started_at)}
    />
  );

  const focus = (selectedSessionId && sessionsById[selectedSessionId]) || sessions[0] || null;
  const focusCocked = focus ? isCocked(focus) : false;
  const focusProfile = focus ? profiles[focus.id] : null;
  const focusActorBase =
    focusProfile?.tool_assisted && focus?.actor === 'HUMAN_OPERATOR'
      ? 'Human, tool-assisted'
      : focus?.actor === 'AUTOMATED_BOT'
        ? 'Bot'
        : focus?.actor === 'HUMAN_OPERATOR'
          ? 'Human operator'
          : 'Not classified yet';
  const focusActor =
    focusProfile?.confidence && focus?.actor && focus.actor !== 'UNKNOWN'
      ? `${focusActorBase} (${focusProfile.confidence}%)`
      : focusActorBase;
  const focusId = focus?.id ?? null;
  const focusEvents = focus?.event_count;
  useEffect(() => {
    if (!focusId) return undefined;
    let alive = true;
    const timer = setTimeout(() => {
      fetch(`/api/sessions/${focusId}`, FETCH_OPTS)
        .then((res) => {
          if (res.status === 401) {
            handleUnauthorized();
            return null;
          }
          return res.ok ? res.json() : null;
        })
        .then((body) => alive && body && typeof body === 'object' && setFocusDetail({ id: focusId, body }))
        .catch(() => {});
    }, 600);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [focusId, focusEvents, handleUnauthorized]);
  const detail = focusDetail && focusDetail.id === focusId ? focusDetail.body : null;
  const focusIntent = intentView(detail?.intent);
  const focusReturning = returningNote(detail?.returning_match);
  const pendingRulesCount = rules.filter((r) => r.status === 'PENDING').length;

  const handleApproveRule = useCallback(
    async (ruleId) => {
      const res = await fetch(`/api/vaccinate/${ruleId}`, { ...FETCH_OPTS, method: 'POST' });
      if (res.status === 401) {
        handleUnauthorized();
        return null;
      }
      const data = await res.json().catch(() => ({}));
      if (data.rule) {
        setRules((prev) => prev.map((r) => (r.id === data.rule.id ? data.rule : r)));
      }
      fetchInitialState();
      return { ok: res.ok && Boolean(data.ok), message: data.message || data.detail };
    },
    [fetchInitialState, handleUnauthorized],
  );

  const handleUndoRule = useCallback(
    async (ruleId) => {
      const res = await fetch(`/api/vaccinate/${ruleId}/undo`, { ...FETCH_OPTS, method: 'POST' });
      if (res.status === 401) {
        handleUnauthorized();
        return null;
      }
      const data = await res.json().catch(() => ({}));
      if (data.rule) {
        setRules((prev) => prev.map((r) => (r.id === data.rule.id ? data.rule : r)));
      }
      fetchInitialState();
      return { ok: res.ok && Boolean(data.ok), message: data.message || data.detail };
    },
    [fetchInitialState, handleUnauthorized],
  );

  const dismissCanaryAlert = useCallback((alertId) => {
    if (alertId) dismissedAlertsRef.current.add(alertId);
    setCanaryAlerts((prev) => prev.filter((a) => a.alertId !== alertId));
  }, []);

  return (
    <div className="relative flex h-screen h-dvh w-full flex-col overflow-clip bg-deck-900 font-board text-cloud">
      <DashboardHeader
        wsState={wsState}
        health={health}
        healthError={healthError}
        aiName={aiName}
        sessionCount={sessions.length}
        eventCount={eventCount}
        onRefresh={() => {
          fetchHealth();
          fetchInitialState();
        }}
        onSignOut={onSignOut}
      />

      <a href="#defender-views" onClick={(e) => { e.preventDefault(); document.querySelector('#defender-views button')?.focus(); }} className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-fill-amber focus:px-3 focus:py-1.5 focus:text-[14px] focus:font-bold focus:text-strip-ink">
        Skip to the views
      </a>
      <main className="flex min-h-0 flex-1 flex-col lg:flex-row">
        {/* The rack: one flight strip per attacker */}
        <aside className={`flex w-full shrink-0 flex-col border-b border-deck-600 bg-deck-900 lg:max-h-none lg:w-[26rem] lg:border-b-0 lg:border-r ${sessionsOpen ? 'max-h-[55vh]' : 'max-h-none'}`}>
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-deck-600 px-5 py-3">
            <h2 className="font-boardc text-xl font-semibold text-hi">
              Active Sessions <span className="ml-1 text-[15px] font-medium text-cloud-2">{sessions.length}</span>
            </h2>
            <button
              type="button"
              aria-expanded={sessionsOpen}
              aria-controls="session-list"
              onClick={() => setSessionsOpen((v) => !v)}
              className="inline-flex min-h-[2.75rem] items-center gap-1 rounded border border-deck-500 px-3 text-[14.5px] font-semibold text-cloud-2 hover:bg-deck-700 hover:text-hi lg:hidden"
            >
              {sessionsOpen ? 'Hide list' : 'Show list'}
            </button>
            {cockedCount > 0 ? (
              <button
                type="button"
                onClick={acknowledgeAll}
                className="inline-flex items-center gap-1.5 rounded bg-fill-amber px-2.5 py-1 text-sm font-bold text-strip-ink transition-colors hover:brightness-110"
              >
                <Check className="h-4 w-4" strokeWidth={3} aria-hidden="true" />
                Acknowledge {cockedCount}
              </button>
            ) : (
              <button
                type="button"
                disabled={!selectedSessionId}
                onClick={() => setSelectedSessionId(null)}
                className={`rounded px-2 py-1 text-[15px] font-medium transition-colors ${
                  selectedSessionId ? 'text-sig-amber hover:bg-sig-amber/10' : 'cursor-default text-cloud-3'
                }`}
              >
                All Sessions
              </button>
            )}
          </div>

          <div id="session-list" className={`min-h-0 flex-1 overflow-y-auto overflow-x-hidden ${sessionsOpen ? '' : 'hidden'} lg:block`}>
            {sessions.length === 0 ? (
              <div className="px-5 py-10">
                <p className="font-boardc text-2xl font-semibold text-hi">No attackers yet.</p>
                <p className="mt-2 text-[17px] leading-relaxed text-cloud-2">
                  Each visitor gets a strip here. It slides out of line when something new happens, and its gauge fills as they dig deeper.
                </p>
              </div>
            ) : (
              <>
                <ul className="space-y-2 py-3 pl-3">
                  {liveSessions.map(renderStrip)}
                </ul>
                {endedSessions.length > 0 && (
                  <div className="pb-3 pl-3 pr-5">
                    <button
                      type="button"
                      aria-expanded={showEnded}
                      onClick={() => setShowEnded((v) => !v)}
                      className="flex w-full items-center justify-between rounded border border-deck-600 px-3 py-2 text-[14.5px] font-semibold text-cloud-2 transition-colors hover:bg-deck-700 hover:text-hi"
                    >
                      <span>Ended or blocked ({endedSessions.length})</span>
                      <span aria-hidden="true">{showEnded ? 'Hide' : 'Show'}</span>
                    </button>
                    {showEnded && <ul className="mt-2 space-y-2 -ml-3 pl-3">{endedSessions.map(renderStrip)}</ul>}
                  </div>
                )}
              </>
            )}
          </div>
        </aside>

        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          {defenceToast && (
            <div role="status" className="flex shrink-0 items-center justify-between gap-3 border-b border-sig-ok/50 bg-sig-ok/15 px-5 py-2 text-[15px] font-medium text-sig-ok">
              <span>{defenceToast.text}</span>
              <button type="button" onClick={() => setDefenceToast(null)} className="rounded border border-sig-ok/50 px-2.5 py-0.5 text-[13.5px] hover:bg-sig-ok/20">
                Dismiss
              </button>
            </div>
          )}
          <CanaryAlert
            alerts={canaryAlerts}
            onFocusSession={(sid) => {
              setSelectedSessionId(sid);
              setActiveTab('dossier');
            }}
            onDismiss={dismissCanaryAlert}
          />

          {focus && activeTab !== 'overview' && activeTab !== 'investigation' && activeTab !== 'case' && (
            <section aria-label="Attacker in focus" className="shrink-0 border-b border-deck-600 bg-deck-900 px-5 py-2.5">
              <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1.5">
                <div className="flex min-w-0 flex-wrap items-baseline gap-x-4 gap-y-0.5">
                  <p className="text-[14px] text-cloud-3">{selectedSessionId ? 'Watching' : 'Most recent'}</p>
                  <p className="font-boardc text-[24px] font-semibold leading-tight text-hi">{focus.ip}</p>
                  <p className="text-[15px] text-cloud-2">
                    <span title={focusProfile?.reason || undefined}>{focusActor}</span>, {focus.surface === 'TERMINAL' ? 'in the terminal' : 'on the portal'}, depth{' '}
                    <span className="font-semibold text-sig-amber">{focus.depth ?? 0}</span>
                    {focusProfile?.reason && focus.actor !== 'UNKNOWN' && (
                      <span className="text-cloud-3"> (why: {focusProfile.reason})</span>
                    )}
                    {focus.visits > 1 && <span className="text-sig-amber">, returning visitor (visit {focus.visits})</span>}
                    {focus.blocked && <span className="ml-2 rounded-sm bg-fill-bot px-1.5 py-px text-[12.5px] font-bold text-strip-ink">BLOCKED</span>}
                    {!focus.blocked && focus.end_reason && (
                      <span className="ml-2 rounded-sm bg-deck-700 px-1.5 py-px text-[12.5px] font-semibold text-cloud-2">
                        Ended: {focus.end_reason}
                      </span>
                    )}
                  </p>
                  {focusIntent && (
                    <p className="flex basis-full flex-wrap items-center gap-x-2 text-[14.5px] text-hi">
                      <IntentBadge intent={focusIntent} />
                      {focusIntent.verdict}
                      {focusReturning && <span className="text-sig-amber">{focusReturning}</span>}
                    </p>
                  )}
                </div>
                <button
                  type="button"
                  aria-expanded={focusOpen}
                  onClick={() => setFocusOpen((v) => !v)}
                  className="inline-flex items-center rounded border border-deck-500 px-2.5 py-1 text-[13.5px] font-semibold text-cloud-2 transition-colors hover:bg-deck-700 hover:text-hi"
                >
                  {focusOpen ? 'Hide details' : 'Show details'}
                </button>
                {focusCocked && (
                  <button
                    type="button"
                    onClick={() => setSelectedSessionId(focus.id)}
                    className="inline-flex items-center gap-2 rounded bg-fill-amber px-3 py-1 text-[14px] font-bold text-strip-ink transition-colors hover:brightness-110"
                  >
                    <Check className="h-4 w-4" strokeWidth={3} aria-hidden="true" />
                    Acknowledge new activity
                  </button>
                )}
              </div>
              {focusOpen && (
                <>
                  <StoryLine session={focus} milestones={milestones[focus.id] || []} events={events} />
                  <div className="mt-1.5">
                    <DescentTrack milestones={milestones[focus.id] || []} compact />
                  </div>
                </>
              )}
            </section>
          )}

          {/* Workspace views, grouped by what you are doing: watch, investigate, report, defend */}
          <nav id="defender-views" aria-label="Defender views" className="flex shrink-0 flex-nowrap items-center gap-x-2 overflow-x-auto border-b border-deck-600 bg-deck-800 px-4 py-2.5">
            {VIEW_GROUPS.map((group, gi) => (
              <div key={group.label} role="group" aria-label={group.label} className="flex shrink-0 items-center gap-1.5">
                {gi > 0 && <span className="mx-1.5 hidden h-7 w-px bg-deck-500 sm:block" aria-hidden="true" />}
                <span className="mr-1 hidden text-[12.5px] uppercase tracking-wider text-cloud-3 min-[1700px]:inline">{group.label}</span>
                {group.tabs.map((tab) => {
                  const Icon = tab.icon;
                  const active = activeTab === tab.id;
                  const badge = tab.id === 'vaccines' ? pendingRulesCount : 0;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      aria-current={active ? 'page' : undefined}
                      onClick={() => setActiveTab(tab.id)}
                      className={`inline-flex min-h-[2.75rem] shrink-0 items-center gap-2 whitespace-nowrap rounded-md border px-3 py-2 text-[14.5px] font-semibold transition-colors sm:min-h-0 ${
                        active
                          ? 'border-fill-amber bg-deck-700 text-hi shadow-[inset_0_-3px_0_0_#ffb938]'
                          : 'border-deck-600 bg-deck-900 text-cloud hover:border-deck-500 hover:bg-deck-700 hover:text-hi'
                      }`}
                    >
                      <Icon className={`h-4 w-4 ${active ? 'text-sig-amber' : 'text-cloud-3'}`} aria-hidden="true" />
                      <span>{tab.label}</span>
                      {badge > 0 && (
                        <span className="rounded-sm bg-fill-amber px-1.5 py-px text-[12.5px] font-bold text-strip-ink">
                          {badge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>

          <ViewBoundary resetKey={`${activeTab}:${focus?.id || ''}`}>
          {activeTab === 'overview' && (
            <Overview
              sessions={sessions}
              metrics={metrics}
              milestones={milestones}
              events={events}
              canaryAlerts={canaryAlerts}
              selectedSessionId={selectedSessionId}
              onSelectSession={(sid) => setSelectedSessionId(sid)}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {activeTab === 'feed' && (
            <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto">
              <TrapLayout sessions={sessions} metrics={metrics} milestones={milestones} />
              <div className="flex h-[15rem] shrink-0 flex-col border-b border-deck-600 bg-deck-900 px-5 py-3">
                <TerminalMirror events={events} session={focus} />
              </div>
              <div className="flex h-[36rem] shrink-0 flex-col">
              <LiveFeed
                events={visibleEvents}
                sessionsById={sessionsById}
                selectedSessionId={selectedSessionId}
                highlightedIds={highlightedIds}
                onClearFilter={() => setSelectedSessionId(null)}
                onSelectSession={(sid) => setSelectedSessionId(sid)}
              />
              </div>
            </div>
          )}
          {activeTab === 'demo' && <DemoSplit session={focus} events={events} detail={detail} verified={verified} />}
          {activeTab === 'investigation' && (
            <InvestigationView session={focus} onOpenTab={setActiveTab} onUnauthorized={handleUnauthorized} />
          )}
          {activeTab === 'dossier' && (
            <AttackerDossier
              session={focus}
              onUnauthorized={handleUnauthorized}
              onActionComplete={fetchInitialState}
              onOpenSession={(sid) => setSelectedSessionId(sid)}
            />
          )}
          {activeTab === 'replay' && (
            <SessionReplay session={focus} onUnauthorized={handleUnauthorized} />
          )}
          {activeTab === 'case' && <CaseFile session={focus} onUnauthorized={handleUnauthorized} />}
          {activeTab === 'vaccines' && (
            <div className="flex min-h-0 flex-1 flex-col">
              <VaccinePanel
                rules={rules}
                metrics={metrics}
                verified={verified}
                selectedSessionId={selectedSessionId}
                onApprove={handleApproveRule}
                onUndo={handleUndoRule}
                onRefresh={fetchInitialState}
                onUnauthorized={handleUnauthorized}
              />
              <FincoreRouter onUnauthorized={handleUnauthorized} />
            </div>
          )}
          </ViewBoundary>
        </div>
      </main>
    </div>
  );
}
