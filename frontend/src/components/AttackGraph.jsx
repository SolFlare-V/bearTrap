import React, { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { buildAttackPath } from '@/lib/attackPath.js';
import { originChainIds, originSteps, originText } from '@/lib/demoInsights.js';
import { honeynetGraph } from '@/lib/provenance.js';

/**
 * The attacker's route through the fake world, hand-drawn as responsive SVG (no libraries).
 * Wide containers get a left-to-right layout (three zones side by side). Narrow ones get a vertical layout, so the
 * text never shrinks below about 13 px and the page never scrolls sideways.
 * Colours come only from the theme tokens (rgb(var(--token))), so it follows the light and dark themes.
 */

export function formatClock(iso, withSeconds = false) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', ...(withSeconds ? { second: '2-digit' } : {}), hour12: false });
}

const c = (name) => `rgb(var(--${name}))`;
const WIDE_MIN = 920; // container width (px) at which the left-to-right layout still keeps text >= 13 px
const NW = 148;
const NH = 64;
const FONT_LABEL = 15;
const FONT_SUB = 14;
const FONT_CHIP = 14;

const ZONE_META = {
  portal: { name: 'Portal :8080', lines: ['Portal :8080', 'Entry point'] },
  server: { name: 'prod-fin-srv-01', lines: ['prod-fin-srv-01', 'Shell access'] },
  db: { name: 'db-admin 10.24.8.14', lines: ['db-admin', '10.24.8.14'] },
};

// ---- geometry -----------------------------------------------------------------------------------------------------
const WIDE = (() => {
  const rows = [76, 168, 260, 352];
  return {
    w: 960,
    h: 448,
    nodeW: NW,
    nodeH: NH,
    zones: [
      { id: 'portal', x: 0, y: 0, w: 172, h: 436 },
      { id: 'server', x: 212, y: 0, w: 536, h: 436 },
      { id: 'db', x: 788, y: 0, w: 172, h: 436 },
    ],
    pos: {
      login: [12, rows[1]],
      backup: [226, rows[1]],
      cred: [406, rows[1]],
      read: [586, rows[0]],
      bait: [586, rows[1]],
      persist: [586, rows[2]],
      root: [586, rows[3]],
      credused: [800, rows[0]],
      host: [800, rows[1]],
    },
  };
})();

const TALL = (() => {
  const nodeW = 280;
  const x = 44;
  const pos = {
    login: [x, 52],
    backup: [x, 192],
    cred: [x, 276],
    read: [x, 360],
    bait: [x, 444],
    persist: [x, 528],
    root: [x, 612],
    credused: [x, 756],
    host: [x, 840],
  };
  return {
    w: 340,
    h: 924,
    nodeW,
    nodeH: 60,
    zones: [
      { id: 'portal', x: 0, y: 0, w: 340, h: 128 },
      { id: 'server', x: 0, y: 140, w: 340, h: 548 },
      { id: 'db', x: 0, y: 704, w: 340, h: 212 },
    ],
    pos,
  };
})();

/** Rounded orthogonal path: horizontal to mid-x, vertical, horizontal. */
function stepH(x1, y1, x2, y2, mid) {
  const mx = mid ?? (x1 + x2) / 2;
  if (Math.abs(y2 - y1) < 1) return `M ${x1} ${y1} H ${x2}`;
  const r = Math.min(8, Math.abs(y2 - y1) / 2, Math.abs(mx - x1), Math.abs(x2 - mx));
  const sy = y2 > y1 ? 1 : -1;
  return `M ${x1} ${y1} H ${mx - r} Q ${mx} ${y1} ${mx} ${y1 + sy * r} V ${y2 - sy * r} Q ${mx} ${y2} ${mx + r} ${y2} H ${x2}`;
}

/** Rail on the left gutter: out to a lane, down, back in to the target. */
function railLeft(x, y1, y2, lane) {
  const r = 6;
  return `M ${x} ${y1} H ${lane + r} Q ${lane} ${y1} ${lane} ${y1 + r} V ${y2 - r} Q ${lane} ${y2} ${lane + r} ${y2} H ${x}`;
}

function edgePath(layout, tall, edge) {
  const { pos, nodeW, nodeH } = layout;
  const [fx, fy] = pos[edge.from];
  const [tx, ty] = pos[edge.to];
  if (tall) {
    const lanes = { 'cred>persist': 32, 'cred>root': 24, 'cred>credused': 16 };
    if (lanes[edge.id]) return railLeft(fx, fy + nodeH / 2, ty + nodeH / 2, lanes[edge.id]);
    const ax = fx + nodeW / 2;
    return `M ${ax} ${fy + nodeH} V ${ty}`;
  }
  switch (edge.id) {
    case 'cred>credused':
      return `M ${fx + 118} ${fy} V 60 H ${tx + 118} V ${ty}`;
    case 'read>bait':
    case 'credused>host':
      return `M ${fx + 118} ${fy + nodeH} V ${ty}`;
    case 'cred>read':
    case 'cred>persist':
    case 'cred>root':
      return stepH(fx + nodeW, fy + nodeH / 2, tx, ty + nodeH / 2, fx + nodeW + 16);
    default:
      return `M ${fx + nodeW} ${fy + nodeH / 2} H ${tx}`;
  }
}

// ---- small drawing helpers ----------------------------------------------------------------------------------------
const CHECK = 'M -4.5 0 L -1.5 3.5 L 4.5 -4';
const SHIELD = 'M 0 -6 L6 -3 V2 C6 5 3 7 0 8 C-3 7 -6 5 -6 2 V-3 Z';
const WARN = 'M 0 -6 L 7 6 H -7 Z M 0 -2 V 2 M 0 4 V 4.2';
const FLAG = 'M -4 7 V -6 M -4 -6 H 5 L 2 -2.5 L 5 1 H -4';

function Chip({ x, y, text, color, icon, solid, anchorRight }) {
  const w = Math.round(text.length * 8.4 + 30);
  const left = anchorRight ? x - w : x;
  const stroke = solid ? 'none' : color;
  const fill = solid ? color : c('deck-800');
  const ink = solid ? c('deck-800') : color;
  return (
    <g transform={`translate(${left} ${y})`} aria-hidden="true" pointerEvents="none">
      <rect x="0" y="0" width={w} height="22" rx="4" fill={fill} stroke={stroke} strokeWidth="1.5" />
      <g transform="translate(12 11)" fill="none" stroke={ink} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d={icon} transform="scale(0.85)" />
      </g>
      <text x="22" y="16.5" fontSize={FONT_CHIP} fontWeight="700" fill={ink} style={{ letterSpacing: '0.02em' }}>
        {text}
      </text>
    </g>
  );
}


// ---- simulated honeynet map: one node per emulated host, one edge per hop ------------------------------------------
const HN_WIDE = { w: 960, h: 176, nodeW: 164, nodeH: 64, y: 92 };
const HN_TALL = { w: 340, nodeW: 280, nodeH: 60, x: 44, gap: 26 };

function HoneynetMap({ graph, wide, uid }) {
  const arrow = `${uid}-hn`;
  const n = graph.nodes.length;
  const idx = Object.fromEntries(graph.nodes.map((nd, i) => [nd.id, i]));
  const L = wide ? HN_WIDE : HN_TALL;
  const h = wide ? HN_WIDE.h : 16 + n * (HN_TALL.nodeH + HN_TALL.gap);
  const pos = (i) => (wide ? [12 + i * ((L.w - 24 - L.nodeW) / (n - 1)), L.y] : [L.x, 12 + i * (L.nodeH + L.gap)]);
  const edgeD = (e) => {
    const a = idx[e.from];
    const b = idx[e.to];
    const [ax, ay] = pos(a);
    const [bx, by] = pos(b);
    if (wide) {
      const x1 = ax + L.nodeW / 2;
      const x2 = bx + L.nodeW / 2;
      const lift = 30 + 22 * Math.abs(b - a);
      return `M ${x1} ${ay} C ${x1} ${ay - lift} ${x2} ${by - lift} ${x2} ${by}`;
    }
    if (b === a + 1) return `M ${ax + L.nodeW / 2} ${ay + L.nodeH} V ${by}`;
    const lane = Math.max(6, 34 - 9 * (Math.abs(b - a) - 1));
    return railLeft(ax, ay + L.nodeH / 2, by + L.nodeH / 2, lane);
  };
  return (
    <svg
      viewBox={`0 0 ${wide ? L.w : HN_TALL.w} ${h}`}
      role="group"
      aria-label={`${graph.label}: ${graph.hops} hop${graph.hops === 1 ? '' : 's'} between emulated hosts`}
      className="mx-auto mt-1 block h-auto w-full font-board"
      style={{ maxWidth: wide ? undefined : 560 }}
    >
      <defs>
        <marker id={arrow} viewBox="0 0 10 10" refX="9.5" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto">
          <path d="M0 0 L10 5 L0 10 z" fill={c('sig-amber')} />
        </marker>
      </defs>
      <g aria-hidden="true" fill="none">
        {graph.edges.map((e) => (
          <path key={e.id} d={edgeD(e)} stroke={c('sig-amber')} strokeWidth="2.75" strokeLinecap="round" markerEnd={`url(#${arrow})`} />
        ))}
      </g>
      {graph.nodes.map((nd, i) => {
        const [x, y] = pos(i);
        const ink = nd.reached ? c('deck-800') : c('cloud-2');
        const sub = nd.reached ? c('deck-800') : c('cloud-3');
        return (
          <g key={nd.id} transform={`translate(${x} ${y})`} role="img" aria-label={`${nd.id}, ${nd.ip}, emulated host. ${nd.reached ? 'Reached.' : 'Not reached.'}`} data-honeynode={nd.id}>
            <rect width={L.nodeW} height={L.nodeH} rx="6" fill={nd.reached ? c('sig-amber') : c('deck-800')} stroke={nd.reached ? c('sig-amber') : c('cloud-3')} strokeWidth="1.75" strokeDasharray={nd.reached ? undefined : '6 4'} />
            <text x="12" y={L.nodeH / 2 - 4} fontSize={FONT_LABEL} fontWeight="700" fill={ink}>{nd.id}</text>
            <text x="12" y={L.nodeH / 2 + 15} fontSize={FONT_SUB} fill={sub}>{nd.ip} · emulated</text>
          </g>
        );
      })}
    </svg>
  );
}

const RULE_COLOR = { PENDING: c('sig-amber'), APPLIED: c('sig-ok') };
const RULE_TEXT = { PENDING: 'PENDING', APPLIED: 'APPLIED', ROLLED_BACK: 'UNDONE', FAILED: 'FAILED' };

function nodeAria(node, furthest) {
  const zone = ZONE_META[node.zone]?.name || node.zone;
  const bits = [`${node.label}, on ${zone}.`, `${node.title}.`];
  if (node.reached) {
    const t = formatClock(node.at);
    bits.push(`Reached${t ? ` at ${t}` : ''}${node.points != null ? `, ${node.points} points` : ''}.`);
  } else {
    bits.push('Not reached yet.');
  }
  if (node.tripwire) bits.push('Tripwire fired here.');
  if (node.rule) bits.push(`Defence rule ${(RULE_TEXT[node.rule.status] || node.rule.status).toLowerCase()}.`);
  if (furthest) bits.push('Furthest point reached.');
  return bits.join(' ');
}

function GraphNode({ node, x, y, w, h, selected, focused, furthest, traced, lightDelay, onSelect, onFocus, onBlur }) {
  const reached = node.reached;
  const ink = reached ? c('deck-800') : c('cloud-2');
  const subInk = reached ? c('deck-800') : c('cloud-3');
  const sub = reached
    ? [node.points != null ? `${node.points} pts` : 'seen', formatClock(node.at)].filter(Boolean).join(' · ')
    : 'Not yet';
  const bottomChips = [];
  if (node.tripwire) bottomChips.push({ key: 'trip', text: 'TRIPPED', color: c('sig-bot'), icon: WARN });
  if (node.rule) {
    bottomChips.push({
      key: 'rule',
      text: RULE_TEXT[node.rule.status] || 'RULE',
      color: RULE_COLOR[node.rule.status] || c('cloud-2'),
      icon: SHIELD,
    });
  }
  const onKeyDown = (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelect();
    }
  };
  return (
    <g
      transform={`translate(${x} ${y})`}
      role="button"
      tabIndex={0}
      aria-pressed={selected}
      aria-label={nodeAria(node, furthest)}
      onClick={onSelect}
      onKeyDown={onKeyDown}
      onFocus={onFocus}
      onBlur={onBlur}
      style={{ cursor: 'pointer', outline: 'none' }}
      data-node={node.id}
    >
      {traced && <rect x="-8" y="-8" width={w + 16} height={h + 16} rx="10" fill="none" stroke={c('hi')} strokeWidth="3" strokeDasharray="7 4" aria-hidden="true" />}
      <g className={node.reached && lightDelay != null ? 'bt-route-light motion-reduce:animate-none' : undefined} style={lightDelay != null ? { animationDelay: `${lightDelay}ms` } : undefined}>
      {focused && <rect x="-9" y="-9" width={w + 18} height={h + 18} rx="11" fill="none" stroke={c('hi')} strokeWidth="3" />}
      {selected && <rect x="-5" y="-5" width={w + 10} height={h + 10} rx="9" fill="none" stroke={c('sig-human')} strokeWidth="2.5" />}
      <rect
        x="0"
        y="0"
        width={w}
        height={h}
        rx="6"
        fill={reached ? c('sig-amber') : c('deck-800')}
        stroke={reached ? c('sig-amber') : c('cloud-3')}
        strokeWidth="1.75"
        strokeDasharray={reached ? undefined : '2 0'}
      />
      <text x="12" y={h / 2 - 3} fontSize={FONT_LABEL} fontWeight="700" fill={ink}>
        {node.label}
      </text>
      <text x="12" y={h / 2 + 17} fontSize={FONT_SUB} fill={subInk}>
        {sub}
      </text>
      {reached && (
        <g transform={`translate(${w - 3} 3)`} aria-hidden="true">
          <circle r="10.5" fill={c('deck-800')} stroke={c('sig-amber')} strokeWidth="2" />
          <path d={CHECK} fill="none" stroke={c('sig-amber')} strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
        </g>
      )}
      {furthest && <Chip x={-6} y={-11} text="FURTHEST" color={c('hi')} icon={FLAG} solid />}
      {bottomChips[0] && <Chip x={-6} y={h - 11} text={bottomChips[0].text} color={bottomChips[0].color} icon={bottomChips[0].icon} />}
      {bottomChips[1] && (
        <Chip x={w + 6} y={h - 11} text={bottomChips[1].text} color={bottomChips[1].color} icon={bottomChips[1].icon} anchorRight />
      )}
      </g>
    </g>
  );
}

export default function AttackGraph({ session, milestones, events, canaries, rules, selectedNodeId, onSelectNode, provenanceChain }) {
  const wrapRef = useRef(null);
  const [wide, setWide] = useState(true);
  const [focusedId, setFocusedId] = useState(null);
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');

  const path = useMemo(
    () => buildAttackPath({ milestones, events, canaries, rules }),
    [milestones, events, canaries, rules],
  );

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

  const [traceTarget, setTraceTarget] = useState(null);
  useEffect(() => {
    setFocusedId(null);
    setTraceTarget(null);
  }, [session?.id]);

  // The final target is the furthest reached node; clicking it lights the chain back to the entry.
  const targetId = path.furthestNode?.id ?? null;
  const chainIds = useMemo(
    () => (traceTarget ? originChainIds(path.nodes, path.edges, traceTarget) : []),
    [path, traceTarget],
  );
  const traceText = useMemo(
    () => (traceTarget ? originText(originSteps(provenanceChain, path.nodes, chainIds)) : ''),
    [traceTarget, provenanceChain, path, chainIds],
  );
  const chainSet = useMemo(() => new Set(chainIds), [chainIds]);
  const chainEdgeIds = useMemo(() => {
    const ids = new Set();
    for (let i = 1; i < chainIds.length; i++) ids.add(`${chainIds[i - 1]}>${chainIds[i]}`);
    return ids;
  }, [chainIds]);
  const routeOrder = useMemo(() => {
    const m = {};
    path.nodes.filter((n) => n.reached).sort((a, b) => a.order - b.order).forEach((n, i) => { m[n.id] = i; });
    return m;
  }, [path]);

  const honeynet = useMemo(() => honeynetGraph(provenanceChain, milestones), [provenanceChain, milestones]);
  const layout = wide ? WIDE : TALL;
  const edgesSorted = [...path.edges].sort((a, b) => Number(a.active) - Number(b.active)); // active drawn last, on top
  const arrowOn = `${uid}-on`;
  const arrowOff = `${uid}-off`;

  return (
    <div ref={wrapRef} className="w-full min-w-0">
      <svg
        key={session?.id ?? 'none'}
        viewBox={`0 0 ${layout.w} ${layout.h}`}
        role="group"
        aria-label={`Attack path: ${path.totals.reached} of ${path.totals.nodes} steps reached`}
        className="mx-auto block h-auto w-full font-board"
        style={{ maxWidth: wide ? undefined : 560 }}
      >
        <defs>
          <marker id={arrowOn} viewBox="0 0 10 10" refX="9.5" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto">
            <path d="M0 0 L10 5 L0 10 z" fill={c('sig-amber')} />
          </marker>
          <marker id={arrowOff} viewBox="0 0 10 10" refX="9.5" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto">
            <path d="M0 0 L10 5 L0 10 z" fill={c('cloud-3')} />
          </marker>
        </defs>

        {layout.zones.map((z) => {
          const meta = ZONE_META[z.id];
          return (
            <g key={z.id} aria-hidden="true">
              <rect x={z.x} y={z.y} width={z.w} height={z.h} rx="8" fill={c('deck-900')} stroke={c('deck-600')} strokeWidth="1.5" />
              {wide ? (
                <>
                  <text x={z.x + 14} y="24" fontSize="15" fontWeight="700" fill={c('hi')}>{meta.lines[0]}</text>
                  <text x={z.x + 14} y="42" fontSize="14" fill={c('cloud-2')}>{meta.lines[1]}</text>
                </>
              ) : (
                <text x={z.x + 52} y={z.y + 26} fontSize="15" fontWeight="700" fill={c('hi')}>
                  {meta.name}
                </text>
              )}
            </g>
          );
        })}

        <g aria-hidden="true" fill="none">
          {edgesSorted.map((e) => (
            <path
              key={e.id}
              d={edgePath(layout, !wide, e)}
              stroke={e.active ? c('sig-amber') : c('cloud-3')}
              strokeWidth={chainEdgeIds.has(e.id) ? 4.5 : e.active ? 2.75 : 1.75}
              strokeDasharray={e.active ? undefined : '6 5'}
              strokeLinecap="round"
              markerEnd={`url(#${e.active ? arrowOn : arrowOff})`}
            />
          ))}
        </g>

        {path.nodes.map((n) => {
          const [x, y] = layout.pos[n.id];
          return (
            <GraphNode
              key={n.id}
              node={n}
              x={x}
              y={y}
              w={layout.nodeW}
              h={layout.nodeH}
              selected={selectedNodeId === n.id}
              focused={focusedId === n.id}
              furthest={path.furthestNode?.id === n.id}
              traced={chainSet.has(n.id)}
              lightDelay={routeOrder[n.id] != null ? routeOrder[n.id] * 140 : null}
              onSelect={() => {
                onSelectNode?.(n.id);
                setTraceTarget((cur) => (n.id === targetId && cur !== n.id ? n.id : null));
              }}
              onFocus={(e) => {
                let visible = true;
                try { visible = e.currentTarget.matches(':focus-visible'); } catch { /* old browser: always show */ }
                setFocusedId(visible ? n.id : null);
              }}
              onBlur={() => setFocusedId((cur) => (cur === n.id ? null : cur))}
            />
          );
        })}
      </svg>
      {honeynet.hops > 0 && (
        <div className="mt-3" data-testid="honeynet-map">
          <p className="text-[14.5px] font-semibold text-hi">{honeynet.label}</p>
          <p className="text-[13.5px] text-cloud-3">Each host below is an emulation inside BearTrap. The arrows are the hops the attacker made with ssh.</p>
          <HoneynetMap graph={honeynet} wide={wide} uid={uid} />
        </div>
      )}
      {targetId && (
        <p className="mt-2 text-[13.5px] text-cloud-3">
          {traceTarget ? 'Origin trace is on. Select the final target again to clear it.' : 'Select the final target (marked FURTHEST) to trace it back to the entry.'}
        </p>
      )}
      <p role="status" className={traceText ? 'mt-1 text-[14.5px] text-cloud' : 'sr-only'}>{traceText}</p>
    </div>
  );
}
