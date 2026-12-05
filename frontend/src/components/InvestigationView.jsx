import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, FileSearch, FileText, History, RefreshCw, Shield } from 'lucide-react';
import AttackGraph, { formatClock } from '@/components/AttackGraph.jsx';
import IntentBadge from '@/components/IntentBadge.jsx';
import { intentView, returningNote } from '@/lib/demoInsights.js';
import { buildAttackPath } from '@/lib/attackPath.js';
import { redactText } from '@/lib/caseStory.js';
import { honeynetGraph } from '@/lib/provenance.js';

const FETCH_OPTS = { credentials: 'same-origin' };

const VERDICT_STYLE = {
  MALICIOUS: 'bg-fill-bot text-strip-ink',
  SUSPICIOUS: 'bg-fill-amber text-strip-ink',
  BENIGN: 'bg-fill-ok text-strip-ink',
};

const ACTOR_NAME = { AUTOMATED_BOT: 'Bot', HUMAN_OPERATOR: 'Human operator' };
const RULE_WORD = { PENDING: 'Pending', APPLIED: 'Applied', ROLLED_BACK: 'Undone', FAILED: 'Failed' };
const EVIDENCE_LIMIT = 5;
const ZONE_NAME = { portal: 'Portal :8080', server: 'prod-fin-srv-01', db: 'db-admin 10.24.8.14' };

class HttpError extends Error {
  constructor(status) {
    super(`HTTP ${status}`);
    this.status = status;
  }
}

async function getJson(url) {
  const res = await fetch(url, FETCH_OPTS);
  if (res.status === 401) return { unauthorized: true };
  if (!res.ok) throw new HttpError(res.status);
  return { body: await res.json() };
}

const isObj = (v) => v != null && typeof v === 'object' && !Array.isArray(v);
const list = (v) => (Array.isArray(v) ? v : []);
const text = (v) => (v == null ? '' : String(v));

/** Attacker-typed text for display: bounded first, then secrets masked, then shortened. */
function safe(value, max = 120) {
  return clip(redactText(text(value).slice(0, 2000)), max);
}

function clip(text, max = 120) {
  const t = String(text ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/**
 * The "Investigation" tab: the attacker's route as a graph (hero), the evidence behind the selected step, and
 * shortcuts to the dossier, replay and case file. Fetches the dossier and the replay for the focused session itself.
 */
export default function InvestigationView({ session, onOpenTab, onUnauthorized }) {
  const [data, setData] = useState(null); // { forId, dossier, replay }
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [pick, setPick] = useState({ forId: null, nodeId: null });
  const unauthorizedRef = useRef(onUnauthorized);
  unauthorizedRef.current = onUnauthorized;

  const sid = session?.id ?? null;

  // First load of a session is immediate; refetches caused by new events wait ~800 ms (at most ~3 s while events keep coming).
  const lastRunRef = useRef({ sid: null, key: -1 });
  const pendingSinceRef = useRef(null);
  useEffect(() => {
    if (!sid) return undefined;
    let alive = true;
    const immediate = lastRunRef.current.sid !== sid || lastRunRef.current.key !== reloadKey;
    if (pendingSinceRef.current == null) pendingSinceRef.current = Date.now();
    const wait = immediate ? 0 : Math.max(0, Math.min(800, 3000 - (Date.now() - pendingSinceRef.current)));
    const run = () => {
      pendingSinceRef.current = null;
      lastRunRef.current = { sid, key: reloadKey };
      setLoading(true);
      setError(null);
      Promise.all([getJson(`/api/sessions/${sid}`), getJson(`/api/sessions/${sid}/replay`)])
        .then(([d, r]) => {
          if (!alive) return;
          if (d.unauthorized || r.unauthorized) {
            unauthorizedRef.current?.();
            return;
          }
          setData({ forId: sid, dossier: isObj(d.body) ? d.body : {}, replay: isObj(r.body) ? r.body : {} });
        })
        .catch((err) => {
          if (!alive) return;
          setError(err?.status === 404 ? 'This session no longer exists.' : 'Could not load the route for this session.');
        })
        .finally(() => {
          if (alive) setLoading(false);
        });
    };
    const timer = setTimeout(run, wait);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [sid, session?.event_count, session?.depth, session?.blocked, session?.end_reason, reloadKey]);

  const ready = Boolean(data && data.forId === sid);
  const dossier = ready ? data.dossier : null;
  const replay = ready ? data.replay : null;

  const milestones = useMemo(() => {
    const fromDossier = list(dossier?.milestones);
    const fromReplay = list(replay?.milestones);
    return fromDossier.length ? fromDossier : fromReplay;
  }, [dossier, replay]);
  const events = useMemo(() => list(replay?.events), [replay]);
  const canaries = useMemo(() => list(dossier?.canaries), [dossier]);
  const rules = useMemo(() => list(dossier?.rules), [dossier]);

  const path = useMemo(() => buildAttackPath({ milestones, events, canaries, rules }), [milestones, events, canaries, rules]);

  const openTab = useCallback((id) => onOpenTab?.(id), [onOpenTab]);

  if (!session) {
    return (
      <div className="flex flex-1 items-center justify-center bg-deck-800 p-8 text-center text-[17px] text-cloud-2">
        Pick an attacker on the left to see the route they took.
      </div>
    );
  }

  // the graph keeps its own selection per session; default to the furthest point reached
  const requested = pick.forId === sid ? pick.nodeId : null;
  const selected = path.nodes.find((n) => n.id === requested) || path.furthestNode || null;

  const live = isObj(dossier?.session) ? dossier.session : session;
  const profile = isObj(dossier?.profile) ? dossier.profile : { actor: session.actor || 'UNKNOWN', confidence: null };
  const verdict = text(dossier?.verdict || session.verdict) || null;
  const actorName = (profile.tool_assisted && profile.actor === 'HUMAN_OPERATOR' ? 'Human, tool-assisted' : ACTOR_NAME[profile.actor]) || 'Not classified yet';
  const status = live.blocked ? 'Blocked' : live.end_reason ? `Ended (${safe(live.end_reason, 40)})` : 'Active';
  const intentInfo = intentView(dossier?.intent);
  const returning = returningNote(dossier?.returning_match);
  const confidence = Number.isFinite(Number(profile.confidence)) && profile.confidence != null ? Number(profile.confidence) : null;

  return (
    <section aria-label="Investigation" className="flex min-h-0 min-w-0 flex-1 flex-col gap-4 overflow-y-auto overflow-x-hidden bg-deck-800 p-5">
      {/* who */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded border border-deck-600 bg-deck-900/80 px-4 py-3">
        <p className="font-boardc text-2xl font-semibold text-hi">{safe(live.ip, 60)}</p>
        <p className="text-[15px] text-cloud">
          {actorName}
          {confidence != null && profile.actor !== 'UNKNOWN' && (
            <span className="ml-1.5 font-semibold text-sig-amber">{confidence}%</span>
          )}
        </p>
        {verdict && (
          <span className={`rounded-sm px-2 py-0.5 text-[13px] font-bold ${VERDICT_STYLE[verdict] || 'bg-deck-600 text-cloud'}`}>{safe(verdict, 20)}</span>
        )}
        <p className="text-[15px] text-cloud-2">
          Depth <span className="font-semibold text-sig-amber">{text(live.depth ?? session.depth ?? 0)}</span>
        </p>
        <p className="text-[15px] text-cloud-2">{status}</p>
        {intentInfo && <IntentBadge intent={intentInfo} />}
        {intentInfo?.verdict && <p className="basis-full text-[15px] font-medium text-hi">{intentInfo.verdict}</p>}
        {returning && <p className="basis-full text-[14.5px] text-sig-amber">{returning}</p>}
      </div>

      {/* the route */}
      <div className="rounded border border-deck-600 bg-deck-900/80 p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h3 className="font-boardc text-xl font-semibold text-hi">Route through the trap</h3>
          {ready && (
            <p className="text-[14.5px] text-cloud-2" aria-live="polite">
              <span className="font-semibold text-hi">{path.totals.reached}</span> of {path.totals.nodes} steps reached
              {path.totals.points > 0 && <> · <span className="font-semibold text-hi">{path.totals.points}</span> pts</>}
              {path.totals.tripwiresFired > 0 && <> · {path.totals.tripwiresFired} tripwire{path.totals.tripwiresFired > 1 ? 's' : ''} fired</>}
              {path.totals.rulesPending > 0 && <> · {path.totals.rulesPending} rule{path.totals.rulesPending > 1 ? 's' : ''} pending</>}
            </p>
          )}
        </div>

        {!ready && loading && <p className="py-16 text-center text-[16px] text-cloud-2">Loading the route…</p>}

        {!ready && !loading && error && (
          <div role="alert" className="my-6 flex flex-wrap items-center gap-3 rounded border border-sig-bot/50 bg-sig-bot/10 px-4 py-3 text-[15px] text-sig-bot">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="font-medium">{error}</span>
            <button
              type="button"
              onClick={() => setReloadKey((k) => k + 1)}
              className="ml-auto inline-flex items-center gap-1.5 rounded border border-sig-bot/70 px-3 py-1 text-[14px] font-semibold text-sig-bot hover:bg-sig-bot/15"
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" />
              Retry
            </button>
          </div>
        )}

        {ready && (
          <>
            {error && (
              <p role="alert" className="mt-2 text-[14px] text-sig-amber">
                Could not refresh just now. Showing the last route we have.{' '}
                <button type="button" onClick={() => setReloadKey((k) => k + 1)} className="font-semibold underline">
                  Retry
                </button>
              </p>
            )}
            <Legend />
            <div className="mt-3">
              <AttackGraph
                session={session}
                milestones={milestones}
                events={events}
                canaries={canaries}
                rules={rules}
                provenanceChain={dossier?.provenance_chain}
                selectedNodeId={selected?.id ?? null}
                onSelectNode={(nodeId) => setPick({ forId: sid, nodeId })}
              />
            </div>
            {honeynetGraph(dossier?.provenance_chain, milestones).hops > 0 && (
              <p className="mt-3 text-[14px] text-cloud-2">
                Simulated honeynet (emulated hosts): the hosts this attacker hopped to are emulations inside BearTrap. No real machine was reached.
              </p>
            )}
            {path.totals.reached === 0 && (
              <p className="mt-3 text-[15px] text-cloud-2">This attacker has not got past the front door yet. Nothing on the route is reached.</p>
            )}
          </>
        )}
      </div>

      {ready && selected && <EvidencePanel node={selected} furthest={path.furthestNode?.id === selected.id} onOpenReplay={() => openTab('replay')} />}

      {ready && <RouteList nodes={path.nodes} furthestId={path.furthestNode?.id} />}

      <div className="flex flex-wrap gap-2.5 pb-1">
        <OpenButton icon={FileSearch} label="Open dossier" onClick={() => openTab('dossier')} />
        <OpenButton icon={History} label="Open replay" onClick={() => openTab('replay')} />
        <OpenButton icon={FileText} label="Open case file" onClick={() => openTab('case')} />
      </div>
    </section>
  );
}

function OpenButton({ icon: Icon, label, onClick }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex items-center gap-2 rounded border border-deck-500 px-3.5 py-2 text-[15px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700 hover:text-hi"
    >
      <Icon className="h-4 w-4" aria-hidden="true" />
      {label}
    </button>
  );
}

function Legend() {
  return (
    <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1.5 text-[13.5px] text-cloud-2" aria-label="Legend">
      <li className="inline-flex items-center gap-1.5">
        <span className="inline-flex h-4 w-4 items-center justify-center rounded-sm bg-sig-amber text-deck-800" aria-hidden="true">
          <Check className="h-3 w-3" strokeWidth={3.5} />
        </span>
        Reached (filled, with points and time)
      </li>
      <li className="inline-flex items-center gap-1.5">
        <span className="h-4 w-4 rounded-sm border-2 border-cloud-3" aria-hidden="true" />
        Not yet (outlined, dashed link)
      </li>
      <li className="inline-flex items-center gap-1.5">
        <AlertTriangle className="h-4 w-4 text-sig-bot" aria-hidden="true" />
        TRIPPED: a canary fired here
      </li>
      <li className="inline-flex items-center gap-1.5">
        <Shield className="h-4 w-4 text-sig-amber" aria-hidden="true" />
        PENDING / APPLIED: defence rule
      </li>
    </ul>
  );
}

function EvidencePanel({ node, furthest, onOpenReplay }) {
  const shown = node.evidenceEvents.slice(0, EVIDENCE_LIMIT);
  const more = node.evidenceEvents.length - shown.length;
  return (
    <div className="rounded border border-deck-600 bg-deck-900/80 p-4" aria-live="polite">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <h3 className="font-boardc text-xl font-semibold text-hi">{node.label}</h3>
        <span className="text-[14px] text-cloud-3">{ZONE_NAME[node.zone]}</span>
        {node.reached ? (
          <span className="inline-flex items-center gap-1 rounded-sm bg-fill-amber px-2 py-0.5 text-[13px] font-bold text-strip-ink">
            <Check className="h-3.5 w-3.5" strokeWidth={3.5} aria-hidden="true" />
            Reached{node.at ? ` ${formatClock(node.at, true)}` : ''}
            {node.points != null ? ` · ${node.points} pts` : ''}
          </span>
        ) : (
          <span className="rounded-sm border border-cloud-3 px-2 py-0.5 text-[13px] font-semibold text-cloud-2">Not reached yet</span>
        )}
        {furthest && <span className="rounded-sm bg-hi px-2 py-0.5 text-[13px] font-bold text-deck-800">Furthest point reached</span>}
      </div>

      <p className="mt-2 text-[15px] text-cloud-2">{node.title}.</p>
      <p className="mt-1 text-[15px] text-hi">
        {node.detail ? (
          <>
            <span className="text-cloud-3">Detail: </span>
            <span className="break-words font-board">{safe(node.detail, 300)}</span>
          </>
        ) : node.reached ? (
          <span className="text-cloud-3">No detail was recorded for this step.</span>
        ) : (
          <span className="text-cloud-3">No milestone recorded for this step.</span>
        )}
      </p>

      {node.tripwire && (
        <p className="mt-2 flex flex-wrap items-center gap-2 text-[14.5px] text-sig-bot">
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="font-semibold">Tripwire fired{node.tripwire.count > 1 ? ` ${node.tripwire.count} times` : ''}</span>
          {node.tripwire.items.map((cn) => (
            <span key={cn.id ?? cn.filename} className="break-all font-board text-[13.5px] text-cloud">
              {safe(cn.filename || cn.placement, 120)}
            </span>
          ))}
          {node.tripwire.at && <span className="text-cloud-2">at {formatClock(node.tripwire.at, true)}</span>}
        </p>
      )}
      {!node.tripwire && node.canaries.length > 0 && (
        <p className="mt-2 text-[14px] text-cloud-3">
          {node.canaries.length} canary armed here, not triggered: <span className="font-board">{node.canaries.map((cn) => safe(cn.filename || cn.placement, 80)).join(', ')}</span>
        </p>
      )}
      {node.rule && (
        <p className="mt-2 flex flex-wrap items-center gap-2 text-[14.5px] text-cloud">
          <Shield className="h-4 w-4 shrink-0 text-sig-amber" aria-hidden="true" />
          <span className="font-semibold">Defence rule {(RULE_WORD[node.rule.status] || safe(node.rule.status, 20)).toLowerCase()}</span>
          <span className="font-board text-[13.5px] text-cloud-2">{node.rule.items.map((r) => `${safe(r.attack, 40)} (${RULE_WORD[r.status] || safe(r.status, 20)})`).join(', ')}</span>
        </p>
      )}

      <h4 className="mt-4 text-[14px] font-medium text-cloud-3">
        {node.reached ? 'Matching events' : 'Related events (not enough to count as reached)'}
      </h4>
      {shown.length === 0 ? (
        <p className="mt-1 text-[14.5px] text-cloud-3">No matching events recorded.</p>
      ) : (
        <ul className="mt-1.5 space-y-1.5">
          {shown.map((ev, i) => (
            <li key={ev.id ?? i} className="rounded-sm bg-deck-800 px-3 py-2">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[13px] text-cloud-3">
                <span className="font-board">{formatClock(ev.created_at, true) || '--:--'}</span>
                <span>{safe(ev.type, 40)}</span>
                {ev.mitre_id && (
                  <span className="rounded-sm bg-sig-amber/15 px-1.5 py-px font-board font-semibold text-sig-amber">
                    {safe(ev.mitre_id, 20)}
                    {ev.mitre_name ? ` · ${safe(ev.mitre_name, 80)}` : ''}
                  </span>
                )}
              </div>
              <p className="mt-0.5 break-all font-board text-[14px] text-hi">
                <span className="mr-1.5 text-sig-amber" aria-hidden="true">$</span>
                {safe(ev.input) || <span className="text-cloud-3">(empty)</span>}
              </p>
            </li>
          ))}
        </ul>
      )}
      {more > 0 && (
        <p className="mt-2 text-[14px] text-cloud-2">
          {more} more.{' '}
          <button type="button" onClick={onOpenReplay} className="font-semibold text-sig-amber underline underline-offset-2">
            Open replay for the full session
          </button>
        </p>
      )}
    </div>
  );
}

function RouteList({ nodes, furthestId }) {
  return (
    <details className="rounded border border-deck-600 bg-deck-900/80 px-4 py-3">
      <summary className="cursor-pointer text-[15px] font-medium text-cloud">Route as a text list</summary>
      <ol className="mt-3 list-decimal space-y-1.5 pl-6 text-[14.5px] text-cloud">
        {[...nodes]
          .sort((a, b) => a.order - b.order)
          .map((n) => (
            <li key={n.id}>
              <span className="font-semibold text-hi">{n.label}</span> on {ZONE_NAME[n.zone]}:{' '}
              {n.reached
                ? `reached${n.at ? ` at ${formatClock(n.at, true)}` : ''}${n.points != null ? `, ${n.points} points` : ''}`
                : 'not reached yet'}
              {n.detail ? `. ${safe(n.detail, 160)}` : ''}
              {n.tripwire ? '. Tripwire fired here' : ''}
              {n.rule ? `. Defence rule ${(RULE_WORD[n.rule.status] || safe(n.rule.status, 20)).toLowerCase()}` : ''}
              {furthestId === n.id ? '. Furthest point reached' : ''}.
            </li>
          ))}
      </ol>
    </details>
  );
}
