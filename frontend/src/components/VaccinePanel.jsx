import React, { useState } from 'react';
import { Check, Copy, RotateCcw, ShieldAlert, ShieldCheck } from 'lucide-react';
import DefenceCenter, { TargetBadge } from '@/components/DefenceCenter.jsx';
import { effortView } from '@/lib/demoInsights.js';

const STATUS_META = {
  PENDING: { label: 'Pending approval', cls: 'bg-fill-amber text-strip-ink' },
  APPLIED: { label: 'Applied in Nginx', cls: 'bg-fill-ok text-strip-ink' },
  FAILED: { label: 'Validation failed', cls: 'bg-fill-bot text-strip-ink' },
  ROLLED_BACK: { label: 'Rolled back', cls: 'bg-deck-600 text-cloud-2' },
};

function formatDwell(ms) {
  const sec = Math.round((Number(ms) || 0) / 1000);
  if (sec < 60) return `${sec} s`;
  const m = Math.floor(sec / 60);
  return `${m}m ${sec % 60}s`;
}

const stamp = (iso) => {
  const d = iso ? new Date(iso) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '';
};

/** Detected, drafted, approved, enforced. Only steps that have really happened are filled; times come from the rule record. */
function RuleTimeline({ rule }) {
  const applied = rule.status === 'APPLIED';
  const steps = [
    { label: 'Attack detected', time: stamp(rule.created_at), done: true },
    { label: 'Rule drafted and checked', time: stamp(rule.created_at), done: true },
    { label: rule.status === 'FAILED' ? 'Validation failed' : 'Approved', time: applied ? stamp(rule.applied_at) : '', done: applied || rule.status === 'ROLLED_BACK' },
    { label: rule.status === 'ROLLED_BACK' ? 'Rolled back' : 'Enforced at the gateway', time: '', done: applied || rule.status === 'ROLLED_BACK' },
  ];
  return (
    <ol className="mt-3 flex flex-wrap gap-x-5 gap-y-1" aria-label="Rule timeline">
      {steps.map((st) => (
        <li key={st.label} className="flex items-center gap-1.5 text-[13.5px]">
          <span aria-hidden="true" className={`h-2.5 w-2.5 rounded-full ${st.done ? 'bg-fill-ok' : 'border-2 border-deck-500'}`} />
          <span className={st.done ? 'font-semibold text-hi' : 'text-cloud-3'}>{st.label}</span>
          {st.time && <span className="text-cloud-3">{st.time}</span>}
          <span className="sr-only">{st.done ? ', done' : ', not yet'}</span>
        </li>
      ))}
    </ol>
  );
}

/**
 * Auto-Vaccination rule review & approval panel + live impact metrics.
 */
export default function VaccinePanel({
  rules = [],
  metrics = null,
  verified = [],
  selectedSessionId = null,
  onApprove,
  onUndo,
  onRefresh,
  onUnauthorized,
}) {
  const [busyId, setBusyId] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [feedback, setFeedback] = useState(null); // { ok, text }

  const visibleRules = selectedSessionId
    ? rules.filter((r) => r.session_id === selectedSessionId || r.status === 'APPLIED')
    : rules;

  const handleApprove = async (id) => {
    setBusyId(id);
    setFeedback(null);
    const res = await onApprove(id);
    setBusyId(null);
    if (res) {
      setFeedback({ ok: res.ok, text: res.message || (res.ok ? 'Rule validated and applied' : 'Validation failed') });
    }
  };

  const handleUndo = async (id) => {
    setBusyId(id);
    setFeedback(null);
    const res = await onUndo(id);
    setBusyId(null);
    if (res) {
      setFeedback({ ok: res.ok, text: res.message || (res.ok ? 'Rule rolled back' : 'Rollback failed') });
    }
  };

  const copyIptables = async (rule) => {
    if (!rule.iptables_rule) return;
    try {
      await navigator.clipboard.writeText(rule.iptables_rule);
      setCopiedId(rule.id);
      setTimeout(() => setCopiedId((cur) => (cur === rule.id ? null : cur)), 1800);
    } catch {
      // Clipboard may be unavailable in non-HTTPS test runners; fall back silently.
    }
  };

  const mSessions = metrics?.sessions || {};
  const mEvents = metrics?.events || {};
  const mRules = metrics?.rules || {};
  const mCanaries = metrics?.canaries || {};
  const effort = effortView(metrics?.effort);

  return (
    <section className="flex min-h-0 flex-1 flex-col overflow-y-auto bg-deck-800 p-5">
      {/* Impact metrics bar */}
      <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-4">
        <MetricTile label="Sessions" value={mSessions.total_sessions ?? 0} sub={`${mSessions.active_sessions ?? 0} active`} />
        <MetricTile label="Cache vs LLM" value={`${mEvents.shell_cache_hit_pct ?? 0}%`} sub={`${mEvents.shell_cache ?? 0} cache · ${mEvents.shell_llm ?? 0} AI`} />
        <MetricTile label="Added dwell time" value={formatDwell(mEvents.added_dwell_ms)} sub="tarpit total" />
        <MetricTile label="MITRE coverage" value={`${mEvents.mitre_coverage_pct ?? 0}%`} sub={`${mEvents.mitre_tagged ?? 0} tagged`} />
        <MetricTile label="Canary hits" value={mCanaries.total_canary_hits ?? 0} sub={`${mCanaries.triggered_canaries ?? 0} tripped`} />
        <MetricTile label="Rules enforced" value={mRules.applied_rules ?? 0} sub={`${mRules.pending_rules ?? 0} pending`} />
        <MetricTile label="Model probes blocked" value={mEvents.injection_blocked ?? 0} sub="never reached the model" />
        <MetricTile label="AI agents suspected" value={mEvents.ai_agent_sessions ?? 0} sub="followed the bait note" />
      </div>

      {effort && (
        <section aria-label="Attacker effort and estimated cost" className="mb-5 rounded border border-deck-600 bg-deck-900/80 px-3.5 py-3">
          <p className="text-[13px] text-cloud-3">Attacker effort wasted</p>
          <p className="font-boardc text-2xl font-bold leading-tight text-hi">
            {effort.minutes != null ? `${effort.minutes} min` : 'n/a'}
            {effort.range && <span className="ml-3 text-sig-amber">about {effort.range}</span>}
          </p>
          {effort.assumptions.length > 0 && (
            <>
              <p className="mt-1.5 text-[13px] font-medium text-cloud-3">Assumptions behind the estimate</p>
              <ul className="mt-0.5 list-disc space-y-0.5 pl-5 text-[13.5px] text-cloud-2">
                {effort.assumptions.map((a) => <li key={a}>{a}</li>)}
              </ul>
            </>
          )}
        </section>
      )}

      <DefenceCenter rules={rules} verified={verified} onUnauthorized={onUnauthorized} onUndo={onUndo} onApprove={handleApprove} />

      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-boardc text-2xl font-semibold text-hi">Auto-Vaccination Rules</h3>
          <p className="text-[15px] text-cloud-2">
            Detected attack techniques are drafted as escaped Nginx rules. A rule goes live by itself only after it passes the normal-traffic test and <code className="font-board text-[13.5px] text-cloud">nginx -t</code>; anything else waits here for you.
          </p>
        </div>
        {onRefresh && (
          <button
            type="button"
            onClick={onRefresh}
            className="rounded border border-deck-500 px-3 py-1.5 text-[15px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700"
          >
            Refresh rules
          </button>
        )}
      </div>

      {feedback && (
        <div
          role="status"
          className={`mb-4 rounded border px-4 py-2.5 text-[15px] font-medium ${
            feedback.ok
              ? 'border-sig-ok/50 bg-sig-ok/15 text-sig-ok'
              : 'border-sig-bot/50 bg-sig-bot/15 text-sig-bot'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {visibleRules.length === 0 ? (
        <div className="flex flex-1 flex-col items-start justify-center rounded border border-deck-600 bg-deck-900/60 p-8">
          <p className="font-boardc text-2xl font-semibold text-hi">No vaccination rules drafted yet.</p>
          <p className="mt-2 max-w-xl text-[16px] leading-relaxed text-cloud-2">
            When an attacker sends SQL injection, XSS, path traversal, reverse-shell, or command-injection payloads, BearTrap extracts a safe signature and queues it here for one-click approval.
          </p>
        </div>
      ) : (
        <ul className="space-y-3">
          {visibleRules.map((rule) => {
            const st = STATUS_META[rule.status] || { label: rule.status, cls: 'bg-deck-600 text-cloud' };
            const isBusy = busyId === rule.id;
            return (
              <li
                key={rule.id}
                className="rounded border border-deck-600 bg-deck-900/80 p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-boardc text-lg font-bold text-hi">#{rule.id}</span>
                    <span className="rounded-sm bg-deck-700 px-2 py-0.5 font-board text-[13.5px] font-semibold text-sig-amber">
                      {rule.attack}
                    </span>
                    <span className={`rounded-sm px-2 py-0.5 text-[13px] font-bold ${st.cls}`}>
                      {st.label}
                    </span>
                    <TargetBadge target={rule.target} />
                    {rule.auto && rule.status === 'APPLIED' && (
                      <span className="rounded-sm bg-deck-700 px-2 py-0.5 text-[13px] font-semibold text-cloud">Automatic</span>
                    )}
                    {rule.hold_reason && rule.status === 'PENDING' && (
                      <span className="text-[13.5px] text-cloud-2">Held: {rule.hold_reason}</span>
                    )}
                    {rule.session_id && (
                      <span className="font-board text-[13px] text-cloud-3">
                        session {rule.session_id.slice(0, 8)}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {rule.status === 'APPLIED' ? (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleUndo(rule.id)}
                        className="inline-flex items-center gap-1.5 rounded border border-deck-500 px-3 py-1.5 text-[14.5px] font-semibold text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700 disabled:opacity-50"
                      >
                        <RotateCcw className="h-4 w-4" aria-hidden="true" />
                        {isBusy ? 'Rolling back…' : 'Undo'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleApprove(rule.id)}
                        aria-label={rule.target === 'real' ? `Approve real server rule ${rule.id}` : undefined}
                        className="inline-flex items-center gap-1.5 rounded bg-fill-amber px-3.5 py-1.5 text-[14.5px] font-bold text-strip-ink transition-colors hover:brightness-110 disabled:opacity-50"
                      >
                        {rule.status === 'FAILED' ? (
                          <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                        )}
                        {isBusy ? 'Validating…' : 'Vaccinate & Block'}
                      </button>
                    )}
                  </div>
                </div>

                <RuleTimeline rule={rule} />

                <div className="mt-3 space-y-2">
                  <div>
                    <p className="text-[13px] font-medium uppercase tracking-wide text-cloud-3">Nginx gateway rule</p>
                    <pre className="mt-1 overflow-x-auto rounded-sm bg-deck-800 px-3 py-2 font-board text-[13.5px] text-cloud">
                      {rule.nginx_rule}
                    </pre>
                  </div>
                  {rule.iptables_rule && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-sm bg-deck-800 px-3 py-2">
                      <code className="min-w-0 break-all font-board text-[13px] text-cloud-2">{rule.iptables_rule}</code>
                      <button
                        type="button"
                        onClick={() => copyIptables(rule)}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-deck-500 px-2.5 py-1 text-[13px] font-medium text-cloud transition-colors hover:border-cloud-3 hover:bg-deck-700"
                      >
                        {copiedId === rule.id ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-sig-ok" aria-hidden="true" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                            Copy iptables
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function MetricTile({ label, value, sub }) {
  return (
    <div className="rounded border border-deck-600 bg-deck-900/80 px-3.5 py-2.5">
      <p className="text-[13px] text-cloud-3">{label}</p>
      <p className="font-boardc text-2xl font-bold leading-tight text-hi">{value}</p>
      {sub && <p className="mt-0.5 text-[13px] text-cloud-2">{sub}</p>}
    </div>
  );
}

