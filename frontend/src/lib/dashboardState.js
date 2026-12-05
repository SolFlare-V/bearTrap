// Pure helpers for the defender dashboard page (no React, so Node can test them).

const MAX_SESSIONS = 500;

export function formatRelativeTime(iso) {
  if (!iso) return '—';
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (Number.isNaN(diffSec)) return '—';
  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `${min}m ago`;
  const hrs = Math.floor(min / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

// Deep links: #view=<tab>&s=<session id>. Lets a screen be shared or reloaded exactly as it was.
export const TAB_IDS = ['overview', 'feed', 'demo', 'investigation', 'dossier', 'replay', 'case', 'vaccines'];
const SESSION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function readHash() {
  try {
    const p = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const view = p.get('view');
    const s = p.get('s');
    return { tab: TAB_IDS.includes(view) ? view : null, sid: s && SESSION_ID_RE.test(s) ? s : null };
  } catch {
    return { tab: null, sid: null };
  }
}

export function normalizeSessionsPayload(data) {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.sessions)) return data.sessions;
  return [];
}

export function normalizeEventsPayload(data) {
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.events)) return data.events;
  return [];
}

export function sortSessionsDesc(list) {
  const sorted = [...list].sort((a, b) => {
    const ta = new Date(a.last_active_at || a.started_at || 0).getTime();
    const tb = new Date(b.last_active_at || b.started_at || 0).getTime();
    return tb - ta;
  });
  return sorted.slice(0, MAX_SESSIONS);
}
