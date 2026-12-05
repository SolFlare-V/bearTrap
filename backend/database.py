"""PostgreSQL access (asyncpg). Schema lives in db/init/*.sql; this module connects, checks, and queries it."""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime
from typing import Any

import asyncpg

log = logging.getLogger("beartrap.db")

MAX_SESSIONS_PER_IP_10MIN = 300

EXPECTED_TABLES = frozenset(
    {"world_state", "sessions", "events", "milestones", "canaries", "rules", "defense_audit", "app_settings"}
)


def _serialize_row(record: asyncpg.Record) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in dict(record).items():
        if isinstance(v, uuid.UUID):
            out[k] = str(v)
        elif isinstance(v, datetime):
            out[k] = v.isoformat()
        else:
            out[k] = v
    return out


async def init_pool(dsn: str, attempts: int = 30, delay_s: float = 1.0) -> asyncpg.Pool:
    """Create the connection pool, retrying while Postgres is still starting."""
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return await asyncpg.create_pool(dsn, min_size=2, max_size=20, command_timeout=10)
        except (OSError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
            last_error = exc
            log.warning("database not ready (attempt %d/%d): %s", attempt, attempts, exc)
            await asyncio.sleep(delay_s)
    raise RuntimeError(f"could not connect to the database after {attempts} attempts") from last_error


async def check_schema(pool: asyncpg.Pool) -> dict[str, Any]:
    """Return {'ok': bool, 'missing': [...]} comparing the live schema with EXPECTED_TABLES."""
    rows = await pool.fetch(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
    )
    present = {r["table_name"] for r in rows}
    missing = sorted(EXPECTED_TABLES - present)
    return {"ok": not missing, "missing": missing}


async def get_session(pool: asyncpg.Pool, session_id: str) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        """
        SELECT s.id, s.attacker_key, s.ip, s.user_agent, s.surface, s.actor, s.depth, s.blocked, s.verdict,
               s.started_at, s.last_active_at, s.ended_at, s.end_reason,
               COALESCE(w.visits, 1) AS visits
        FROM sessions s
        LEFT JOIN world_state w ON w.attacker_key = s.attacker_key
        WHERE s.id = $1::uuid
        """,
        session_id,
    )
    return _serialize_row(row) if row else None


async def session_state(pool: asyncpg.Pool, session_id: str) -> dict[str, Any] | None:
    """Session row plus `ip_blocked` (another session from the same IP is blocked), in ONE query.

    Used on the terminal hot path instead of get_session + is_ip_blocked (two round trips per command).
    """
    row = await pool.fetchrow(
        """
        SELECT s.id, s.attacker_key, s.ip, s.user_agent, s.surface, s.actor, s.depth, s.blocked, s.verdict,
               s.started_at, s.last_active_at, s.ended_at, s.end_reason,
               EXISTS(SELECT 1 FROM sessions b WHERE b.ip = s.ip AND b.blocked) AS ip_blocked
        FROM sessions s
        WHERE s.id = $1::uuid
        """,
        session_id,
    )
    return _serialize_row(row) if row else None


def _clean_text(value: str | None, max_len: int | None = None) -> str | None:
    if value is None:
        return None
    # Drop NUL bytes and replace lone surrogates: PostgreSQL / asyncpg reject both.
    cleaned = value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    return cleaned[:max_len] if max_len is not None else cleaned


async def create_session(
    pool: asyncpg.Pool,
    ip: str,
    user_agent: str,
    surface: str,
    session_id: str | None = None,
    attacker_key: str | None = None,
) -> tuple[dict[str, Any], bool]:
    """Insert a session (or fetch existing if session_id already exists). Returns (row, created)."""
    sid = session_id or str(uuid.uuid4())
    ua_clean = _clean_text(user_agent, 512) if user_agent else None

    # Anti-flood: a single IP cannot create unlimited session rows. Past the cap, reuse its latest session.
    if session_id is None or await get_session(pool, sid) is None:
        recent = await pool.fetchval(
            "SELECT COUNT(*) FROM sessions WHERE ip = $1 AND started_at > now() - interval '10 minutes'",
            ip[:45],
        )
        if recent >= MAX_SESSIONS_PER_IP_10MIN:
            latest = await pool.fetchrow(
                """
                SELECT id, attacker_key, ip, user_agent, surface, actor, depth, blocked, verdict, started_at, last_active_at
                FROM sessions WHERE ip = $1 ORDER BY started_at DESC LIMIT 1
                """,
                ip[:45],
            )
            if latest:
                return _serialize_row(latest), False

    if attacker_key:
        await ensure_world(pool, attacker_key)
    row = await pool.fetchrow(
        """
        INSERT INTO sessions (id, ip, user_agent, surface, attacker_key)
        VALUES ($1::uuid, $2, $3, $4, $5)
        ON CONFLICT (id) DO NOTHING
        RETURNING id, attacker_key, ip, user_agent, surface, actor, depth, blocked, verdict, started_at, last_active_at
        """,
        sid,
        ip[:45],
        ua_clean,
        surface,
        attacker_key,
    )
    if row:
        return _serialize_row(row), True

    existing = await get_session(pool, sid)
    if existing is None:
        raise RuntimeError(f"failed to load or create session {sid}")
    return existing, False


async def is_ip_blocked(pool: asyncpg.Pool, ip: str) -> bool:
    val = await pool.fetchval(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE ip = $1 AND blocked = TRUE)",
        ip[:45],
    )
    return bool(val)


async def log_event(
    pool: asyncpg.Pool,
    *,
    session_id: str,
    event_type: str,
    input_payload: str,
    response_text: str | None,
    source: str | None,
    latency_ms: int,
    mitre_id: str | None = None,
    mitre_name: str | None = None,
    command_class: str | None = None,
    delay_ms: int | None = None,
) -> dict[str, Any]:
    """Persist an event, compute gap_ms from the session's previous event, and touch last_active_at.

    One statement (data-modifying CTEs) = one round trip and one pooled connection held for the shortest time.
    """
    row = await pool.fetchrow(
        """
        WITH prev AS (
            SELECT GREATEST(0, ROUND(EXTRACT(EPOCH FROM (now() - created_at)) * 1000) - COALESCE(delay_ms, 0))::int AS gap
            FROM events
            WHERE session_id = $1::uuid
              AND type NOT IN ('DEFENDER_ACTION', 'MILESTONE', 'PERSISTENCE', 'CRED_USE', 'CANARY_HIT')
            ORDER BY id DESC
            LIMIT 1
        ), ins AS (
            INSERT INTO events (
                session_id, type, input, response, source, latency_ms, mitre_id, mitre_name, gap_ms,
                command_class, delay_ms
            )
            VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, (SELECT gap FROM prev), $9, $10)
            RETURNING id, session_id, type, input, response, source, command_class, latency_ms, delay_ms,
                      mitre_id, mitre_name, gap_ms, created_at
        ), upd AS (
            UPDATE sessions SET last_active_at = now() WHERE id = $1::uuid
        )
        SELECT * FROM ins
        """,
        session_id,
        event_type,
        _clean_text(input_payload, 4096) or "",
        _clean_text(response_text, 8192),
        source,
        latency_ms,
        mitre_id,
        mitre_name,
        command_class,
        delay_ms,
    )
    return _serialize_row(row)


async def list_sessions(
    pool: asyncpg.Pool,
    *,
    limit: int = 50,
    actor: str | None = None,
    blocked: bool | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if actor:
        params.append(actor)
        clauses.append(f"s.actor = ${len(params)}")
    if blocked is not None:
        params.append(blocked)
        clauses.append(f"s.blocked = ${len(params)}")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(limit, 200)))
    query = f"""
        SELECT s.id, s.attacker_key, s.ip, s.user_agent, s.surface, s.actor, s.depth, s.blocked, s.verdict,
               s.started_at, s.last_active_at, s.ended_at, s.end_reason,
               COALESCE(w.visits, 1) AS visits,
               COUNT(e.id)::int AS event_count
        FROM sessions s
        LEFT JOIN world_state w ON w.attacker_key = s.attacker_key
        LEFT JOIN events e ON e.session_id = s.id
        {where}
        GROUP BY s.id, w.visits
        ORDER BY s.last_active_at DESC
        LIMIT ${len(params)}
    """
    rows = await pool.fetch(query, *params)
    return [_serialize_row(r) for r in rows]


async def list_recent_events(
    pool: asyncpg.Pool,
    *,
    limit: int = 100,
    session_id: str | None = None,
) -> list[dict[str, Any]]:
    params: list[Any] = []
    where = ""
    if session_id:
        params.append(session_id)
        where = "WHERE e.session_id = $1::uuid"
    params.append(max(1, min(limit, 500)))
    query = f"""
        SELECT e.id, e.session_id, e.type, e.input, e.response, e.source, e.command_class, e.latency_ms, e.delay_ms,
               e.mitre_id, e.mitre_name, e.gap_ms, e.created_at,
               s.ip, s.surface, s.actor, s.depth, s.blocked
        FROM events e
        JOIN sessions s ON s.id = e.session_id
        {where}
        ORDER BY e.id DESC
        LIMIT ${len(params)}
    """
    rows = await pool.fetch(query, *params)
    return [_serialize_row(r) for r in rows]


# ---------------------------------------------------------------------------
# Attacker world (persistent fake filesystem delta) and milestones
# ---------------------------------------------------------------------------


async def ensure_world(pool: asyncpg.Pool, attacker_key: str) -> None:
    """Create the attacker's world row if it does not exist yet (idempotent)."""
    await pool.execute(
        "INSERT INTO world_state (attacker_key) VALUES ($1) ON CONFLICT (attacker_key) DO NOTHING",
        attacker_key[:64],
    )


async def attach_session_world(pool: asyncpg.Pool, session_id: str, attacker_key: str) -> None:
    """Link a session that predates the world feature (attacker_key IS NULL) to an attacker's world."""
    await ensure_world(pool, attacker_key)
    await pool.execute(
        "UPDATE sessions SET attacker_key = $2 WHERE id = $1::uuid AND attacker_key IS NULL",
        session_id,
        attacker_key[:64],
    )


async def load_world(pool: asyncpg.Pool, attacker_key: str) -> dict[str, Any]:
    """Return {'files': dict, 'records': dict, 'visits': int}; an empty world if the row is missing."""
    row = await pool.fetchrow(
        "SELECT files, records, visits FROM world_state WHERE attacker_key = $1",
        attacker_key[:64],
    )
    if row is None:
        return {"files": {}, "records": {}, "visits": 1}

    def _load(raw: Any) -> dict[str, Any]:
        if isinstance(raw, (bytes, str)):
            try:
                val = json.loads(raw)
            except ValueError:
                return {}
            return val if isinstance(val, dict) else {}
        return dict(raw) if isinstance(raw, dict) else {}

    return {"files": _load(row["files"]), "records": _load(row["records"]), "visits": int(row["visits"])}


async def save_world(pool: asyncpg.Pool, attacker_key: str, files: dict[str, Any], records: dict[str, Any]) -> None:
    await pool.execute(
        """
        UPDATE world_state
        SET files = $2::jsonb, records = $3::jsonb, updated_at = now(), last_seen_at = now()
        WHERE attacker_key = $1
        """,
        attacker_key[:64],
        json.dumps(files, separators=(",", ":")),
        json.dumps(records, separators=(",", ":")),
    )


async def bump_visit(pool: asyncpg.Pool, attacker_key: str) -> int:
    """A returning visitor starts a new visit: increment and return the visit counter."""
    val = await pool.fetchval(
        "UPDATE world_state SET visits = visits + 1, last_seen_at = now() WHERE attacker_key = $1 RETURNING visits",
        attacker_key[:64],
    )
    return int(val) if val is not None else 1


async def record_milestone(
    pool: asyncpg.Pool,
    session_id: str,
    kind: str,
    detail: str,
    points: int,
) -> dict[str, Any] | None:
    """Record a real achievement once (unique per session/kind/detail) and raise sessions.depth.

    Returns {'kind','detail','points','depth'} when it was new, None when it was already counted.
    """
    row = await pool.fetchrow(
        """
        WITH ins AS (
            INSERT INTO milestones (session_id, kind, detail, points)
            VALUES ($1::uuid, $2, $3, $4)
            ON CONFLICT (session_id, kind, detail) DO NOTHING
            RETURNING points
        )
        UPDATE sessions
        SET depth = depth + (SELECT points FROM ins)
        WHERE id = $1::uuid AND EXISTS (SELECT 1 FROM ins)
        RETURNING depth
        """,
        session_id,
        kind[:30],
        (_clean_text(detail, 200) or ""),
        int(points),
    )
    if row is None:
        return None
    return {"kind": kind, "detail": detail, "points": int(points), "depth": int(row["depth"])}


async def list_milestones(pool: asyncpg.Pool, *, limit: int = 500) -> list[dict[str, Any]]:
    """Recent milestones (newest first) so the dashboard can rebuild each attacker's progress after a reload."""
    rows = await pool.fetch(
        """
        SELECT m.session_id, m.kind, m.detail, m.points, m.created_at
        FROM milestones m
        ORDER BY m.id DESC
        LIMIT $1
        """,
        max(1, min(limit, 1000)),
    )
    return [_serialize_row(r) for r in rows]


# ---------------------------------------------------------------------------
# Phase 4 & 5: Profiler, Replay, Canaries, Vaccination Rules, Auto-Stop, Metrics
# ---------------------------------------------------------------------------


async def update_session_actor(pool: asyncpg.Pool, session_id: str, actor: str) -> None:
    await pool.execute(
        "UPDATE sessions SET actor = $2 WHERE id = $1::uuid",
        session_id,
        actor,
    )


async def update_session_verdict(pool: asyncpg.Pool, session_id: str, verdict: str) -> None:
    await pool.execute(
        "UPDATE sessions SET verdict = $2 WHERE id = $1::uuid",
        session_id,
        verdict,
    )


async def end_session(
    pool: asyncpg.Pool,
    session_id: str,
    end_reason: str,
    *,
    block: bool = False,
) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        """
        UPDATE sessions
        SET ended_at = COALESCE(ended_at, now()),
            end_reason = COALESCE(end_reason, $2),
            blocked = CASE WHEN $3 THEN TRUE ELSE blocked END
        WHERE id = $1::uuid
        RETURNING id, attacker_key, ip, user_agent, surface, actor, depth, blocked, verdict,
                  started_at, last_active_at, ended_at, end_reason
        """,
        session_id,
        end_reason,
        block,
    )
    return _serialize_row(row) if row else None


async def block_session(pool: asyncpg.Pool, session_id: str) -> dict[str, Any] | None:
    return await end_session(pool, session_id, "BLOCKED", block=True)


async def list_session_events_ordered(
    pool: asyncpg.Pool,
    session_id: str,
    *,
    limit: int = 500,
    latest: bool = False,
) -> list[dict[str, Any]]:
    """Session events oldest-first. With latest=True the newest `limit` events are returned (still oldest-first)."""
    inner = "ORDER BY id DESC" if latest else "ORDER BY id ASC"
    rows = await pool.fetch(
        f"""
        SELECT * FROM (
            SELECT id, session_id, type, input, response, source, command_class,
                   latency_ms, delay_ms, mitre_id, mitre_name, gap_ms, created_at
            FROM events
            WHERE session_id = $1::uuid
            {inner}
            LIMIT $2
        ) recent
        ORDER BY id ASC
        """,
        session_id,
        max(1, min(limit, 1000)),
    )
    return [_serialize_row(r) for r in rows]


async def list_session_milestones(pool: asyncpg.Pool, session_id: str) -> list[dict[str, Any]]:
    rows = await pool.fetch(
        """
        SELECT id, session_id, kind, detail, points, created_at
        FROM milestones
        WHERE session_id = $1::uuid
        ORDER BY id ASC
        """,
        session_id,
    )
    return [_serialize_row(r) for r in rows]


async def ensure_credential_canary(
    pool: asyncpg.Pool,
    *,
    session_id: str | None,
    placement: str,
    filename: str,
    secret: str,
) -> None:
    await pool.execute(
        """
        INSERT INTO canaries (session_id, kind, placement, filename, secret)
        VALUES ($1::uuid, 'CREDENTIAL', $2, $3, $4)
        ON CONFLICT (secret) WHERE secret IS NOT NULL DO NOTHING
        """,
        session_id,
        placement[:100],
        filename[:100],
        secret[:200],
    )


async def get_or_create_canary(
    pool: asyncpg.Pool,
    *,
    session_id: str,
    kind: str,
    placement: str,
    filename: str,
    secret: str | None = None,
) -> dict[str, Any]:
    existing = await pool.fetchrow(
        """
        SELECT id, session_id, kind, placement, filename, secret, triggered, hit_count,
               hit_ip, hit_ua, hit_at, created_at
        FROM canaries
        WHERE session_id = $1::uuid AND kind = $2 AND placement = $3
        LIMIT 1
        """,
        session_id,
        kind,
        placement[:100],
    )
    if existing:
        return _serialize_row(existing)
    row = await pool.fetchrow(
        """
        INSERT INTO canaries (session_id, kind, placement, filename, secret)
        VALUES ($1::uuid, $2, $3, $4, $5)
        RETURNING id, session_id, kind, placement, filename, secret, triggered, hit_count,
                  hit_ip, hit_ua, hit_at, created_at
        """,
        session_id,
        kind,
        placement[:100],
        filename[:100],
        secret[:200] if secret else None,
    )
    return _serialize_row(row)


async def trigger_canary_by_id(
    pool: asyncpg.Pool,
    canary_id: str,
    *,
    hit_ip: str,
    hit_ua: str,
) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        """
        UPDATE canaries
        SET triggered = TRUE,
            hit_count = hit_count + 1,
            hit_ip = $2,
            hit_ua = $3,
            hit_at = COALESCE(hit_at, now())
        WHERE id = $1::uuid
        RETURNING id, session_id, kind, placement, filename, secret, triggered, hit_count,
                  hit_ip, hit_ua, hit_at, created_at
        """,
        canary_id,
        hit_ip[:45],
        _clean_text(hit_ua, 512) or "",
    )
    return _serialize_row(row) if row else None


async def trigger_credential_canary(
    pool: asyncpg.Pool,
    *,
    secret: str,
    hit_ip: str,
    hit_ua: str,
) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        """
        UPDATE canaries
        SET triggered = TRUE,
            hit_count = hit_count + 1,
            hit_ip = $2,
            hit_ua = $3,
            hit_at = COALESCE(hit_at, now())
        WHERE kind = 'CREDENTIAL' AND secret = $1
        RETURNING id, session_id, kind, placement, filename, secret, triggered, hit_count,
                  hit_ip, hit_ua, hit_at, created_at
        """,
        secret[:200],
        hit_ip[:45],
        _clean_text(hit_ua, 512) or "",
    )
    return _serialize_row(row) if row else None


# Addresses reserved for documentation (RFC 5737). Only the guided demo uses them, so data from them is simulated.
DEMO_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")


async def reset_demo_data(pool: asyncpg.Pool) -> dict[str, int]:
    """Remove everything the guided demo created: its sessions (and their events, milestones, canaries, rules, worlds)
    and the defence audit log. Real visitors are never touched: only documentation-range addresses count as demo."""
    like = [p + "%" for p in DEMO_IP_PREFIXES]
    async with pool.acquire() as conn:
        async with conn.transaction():
            sessions = await conn.fetch("SELECT id, attacker_key FROM sessions WHERE ip LIKE ANY($1::text[])", like)
            ids = [r["id"] for r in sessions]
            keys = [r["attacker_key"] for r in sessions if r["attacker_key"]]
            rules = await conn.fetchval("WITH d AS (DELETE FROM rules WHERE session_id = ANY($1::uuid[]) RETURNING 1) SELECT COUNT(*) FROM d", ids)
            await conn.execute("DELETE FROM canaries WHERE session_id = ANY($1::uuid[])", ids)
            await conn.execute("DELETE FROM sessions WHERE id = ANY($1::uuid[])", ids)
            if keys:
                await conn.execute(
                    "DELETE FROM world_state w WHERE w.attacker_key = ANY($1::text[]) "
                    "AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.attacker_key = w.attacker_key)", keys)
            audit = await conn.fetchval("WITH d AS (DELETE FROM defense_audit RETURNING 1) SELECT COUNT(*) FROM d")
            await conn.execute("UPDATE canaries SET triggered = FALSE, hit_count = 0, hit_ip = NULL, hit_ua = NULL, hit_at = NULL WHERE session_id IS NULL")
    return {"sessions": len(ids), "rules": int(rules or 0), "audit": int(audit or 0)}


async def list_burned_credentials(pool: asyncpg.Pool) -> list[dict[str, Any]]:
    """Honeytoken credentials an attacker actually used (the secrets are the trap's own fake values)."""
    rows = await pool.fetch(
        """
        SELECT placement, filename, secret, hit_ip, hit_at FROM canaries
        WHERE kind = 'CREDENTIAL' AND triggered = TRUE ORDER BY hit_at DESC LIMIT 100
        """
    )
    return [_serialize_row(r) for r in rows]


async def list_canaries(
    pool: asyncpg.Pool,
    *,
    session_id: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    if session_id:
        rows = await pool.fetch(
            """
            SELECT id, session_id, kind, placement, filename, triggered, hit_count,
                   hit_ip, hit_ua, hit_at, created_at
            FROM canaries
            WHERE session_id = $1::uuid OR (session_id IS NULL AND triggered = TRUE)
            ORDER BY created_at DESC
            LIMIT $2
            """,
            session_id,
            max(1, min(limit, 500)),
        )
    else:
        rows = await pool.fetch(
            """
            SELECT id, session_id, kind, placement, filename, triggered, hit_count,
                   hit_ip, hit_ua, hit_at, created_at
            FROM canaries
            ORDER BY triggered DESC, created_at DESC
            LIMIT $1
            """,
            max(1, min(limit, 500)),
        )
    return [_serialize_row(r) for r in rows]


async def create_rule_if_new(
    pool: asyncpg.Pool,
    *,
    session_id: str | None,
    attack: str,
    signature: str,
    nginx_rule: str,
    iptables_rule: str,
    target: str = "honeynet",
) -> tuple[dict[str, Any], bool]:
    """Create a PENDING rule unless an active PENDING or APPLIED rule with the same (attack, signature, target) exists.

    ``target`` is 'honeynet' (engine may auto-apply) or 'real' (a real server: only a person's approval applies it).
    """
    if target not in ("honeynet", "real"):
        raise ValueError("target must be 'honeynet' or 'real'")
    existing = await pool.fetchrow(
        """
        SELECT id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        FROM rules
        WHERE attack = $1 AND signature = $2 AND target = $3 AND status IN ('PENDING', 'APPLIED')
        ORDER BY id DESC
        LIMIT 1
        """,
        attack[:50],
        signature,
        target,
    )
    if existing:
        return _serialize_row(existing), False
    row = await pool.fetchrow(
        """
        INSERT INTO rules (session_id, attack, signature, nginx_rule, iptables_rule, status, target)
        VALUES ($1::uuid, $2, $3, $4, $5, 'PENDING', $6)
        RETURNING id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        """,
        session_id,
        attack[:50],
        signature,
        nginx_rule,
        iptables_rule,
        target,
    )
    return _serialize_row(row), True


async def list_rules(
    pool: asyncpg.Pool,
    *,
    status: str | None = None,
    session_id: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        params.append(status)
        clauses.append(f"status = ${len(params)}")
    if session_id:
        params.append(session_id)
        clauses.append(f"session_id = ${len(params)}::uuid")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(limit, 500)))
    rows = await pool.fetch(
        f"""
        SELECT id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        FROM rules
        {where}
        ORDER BY id DESC
        LIMIT ${len(params)}
        """,
        *params,
    )
    return [_serialize_row(r) for r in rows]


async def get_rule(pool: asyncpg.Pool, rule_id: int) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        """
        SELECT id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        FROM rules
        WHERE id = $1
        """,
        rule_id,
    )
    return _serialize_row(row) if row else None


async def update_rule_status(pool: asyncpg.Pool, rule_id: int, status: str) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        """
        UPDATE rules
        SET status = $2::varchar,
            applied_at = CASE WHEN $2::varchar = 'APPLIED' THEN now() ELSE applied_at END,
            hold_reason = CASE WHEN $2::varchar IN ('APPLIED', 'ROLLED_BACK') THEN NULL ELSE hold_reason END,
            auto = CASE WHEN $2::varchar = 'APPLIED' THEN FALSE ELSE auto END,
            expires_at = CASE WHEN $2::varchar = 'APPLIED' THEN NULL ELSE expires_at END
        WHERE id = $1
        RETURNING id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        """,
        rule_id,
        status,
    )
    return _serialize_row(row) if row else None


async def mark_rule_auto_applied(pool: asyncpg.Pool, rule_id: int, ttl_s: int) -> dict[str, Any] | None:
    """The engine applied this rule by itself: APPLIED, flagged auto, with an expiry."""
    row = await pool.fetchrow(
        """
        UPDATE rules
        SET status = 'APPLIED', auto = TRUE, applied_at = now(), hold_reason = NULL,
            expires_at = now() + make_interval(secs => $2::int)
        WHERE id = $1
        RETURNING id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        """,
        rule_id,
        ttl_s,
    )
    return _serialize_row(row) if row else None


async def hold_rule(pool: asyncpg.Pool, rule_id: int, reason: str) -> dict[str, Any] | None:
    """Keep a rule PENDING for a person to review, and say why."""
    row = await pool.fetchrow(
        """
        UPDATE rules SET hold_reason = $2
        WHERE id = $1 AND status = 'PENDING'
        RETURNING id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        """,
        rule_id,
        reason[:300],
    )
    return _serialize_row(row) if row else None


async def renew_auto_rule(pool: asyncpg.Pool, rule_id: int, ttl_s: int) -> dict[str, Any] | None:
    """The attack was seen again: push the expiry of an auto rule out (never shortens it)."""
    row = await pool.fetchrow(
        """
        UPDATE rules SET expires_at = GREATEST(expires_at, now() + make_interval(secs => $2::int))
        WHERE id = $1 AND auto AND status = 'APPLIED'
        RETURNING id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        """,
        rule_id,
        ttl_s,
    )
    return _serialize_row(row) if row else None


async def list_expired_auto_rules(pool: asyncpg.Pool) -> list[dict[str, Any]]:
    rows = await pool.fetch(
        """
        SELECT id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        FROM rules WHERE status = 'APPLIED' AND auto AND expires_at IS NOT NULL AND expires_at <= now()
        ORDER BY id
        """
    )
    return [_serialize_row(r) for r in rows]


async def add_audit(pool: asyncpg.Pool, *, rule_id: int | None, action: str, actor: str, detail: str = "") -> dict[str, Any]:
    row = await pool.fetchrow(
        """
        INSERT INTO defense_audit (rule_id, action, actor, detail) VALUES ($1, $2, $3, $4)
        RETURNING id, rule_id, action, actor, detail, created_at
        """,
        rule_id,
        action[:20],
        actor[:12],
        _clean_text(detail, 500) or "",
    )
    return _serialize_row(row)


async def list_audit(pool: asyncpg.Pool, limit: int = 100) -> list[dict[str, Any]]:
    rows = await pool.fetch(
        "SELECT id, rule_id, action, actor, detail, created_at FROM defense_audit ORDER BY id DESC LIMIT $1",
        max(1, min(limit, 500)),
    )
    return [_serialize_row(r) for r in rows]


async def count_audit_since(pool: asyncpg.Pool, action: str, seconds: int) -> int:
    return int(
        await pool.fetchval(
            "SELECT COUNT(*) FROM defense_audit WHERE action = $1 AND created_at > now() - make_interval(secs => $2::int)",
            action,
            seconds,
        )
        or 0
    )


async def get_setting(pool: asyncpg.Pool, key: str, default: str | None = None) -> str | None:
    val = await pool.fetchval("SELECT value FROM app_settings WHERE key = $1", key)
    return default if val is None else str(val)


async def set_setting(pool: asyncpg.Pool, key: str, value: str) -> None:
    await pool.execute(
        "INSERT INTO app_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        key[:40],
        value[:200],
    )


async def list_applied_rules(pool: asyncpg.Pool, target: str = "honeynet") -> list[dict[str, Any]]:
    """Rules the honeynet gateway enforces. Approved real-server rules are exported for that server, never loaded here."""
    rows = await pool.fetch(
        """
        SELECT id, session_id, attack, signature, nginx_rule, iptables_rule, status, applied_at, created_at, auto, expires_at, hold_reason, target
        FROM rules
        WHERE status = 'APPLIED' AND target = $1
        ORDER BY id ASC
        """,
        target,
    )
    return [_serialize_row(r) for r in rows]


async def get_metrics(pool: asyncpg.Pool) -> dict[str, Any]:
    """Compute live impact metrics from PostgreSQL (docs/FINAL_PLAN.md §13)."""
    s_row = await pool.fetchrow(
        """
        SELECT
            COUNT(*)::int AS total_sessions,
            COUNT(*) FILTER (WHERE ended_at IS NULL AND NOT blocked)::int AS active_sessions,
            COUNT(*) FILTER (WHERE blocked)::int AS blocked_sessions,
            COUNT(*) FILTER (WHERE actor = 'AUTOMATED_BOT')::int AS bots,
            COUNT(*) FILTER (WHERE actor = 'HUMAN_OPERATOR')::int AS humans,
            COUNT(*) FILTER (WHERE actor = 'UNKNOWN')::int AS unknown_actors,
            COALESCE(MAX(depth), 0)::int AS max_depth
        FROM sessions
        """
    )
    e_row = await pool.fetchrow(
        """
        SELECT
            COUNT(*)::int AS total_events,
            COUNT(*) FILTER (WHERE source = 'CACHE')::int AS cache_events,
            COUNT(*) FILTER (WHERE source = 'LLM')::int AS llm_events,
            COUNT(*) FILTER (WHERE source = 'STATIC')::int AS static_events,
            COUNT(*) FILTER (WHERE type = 'SHELL_CMD')::int AS shell_cmds,
            COUNT(*) FILTER (WHERE type = 'SHELL_CMD' AND source = 'CACHE')::int AS shell_cache,
            COUNT(*) FILTER (WHERE type = 'SHELL_CMD' AND source = 'LLM')::int AS shell_llm,
            COUNT(*) FILTER (WHERE type != 'DEFENDER_ACTION' AND mitre_id IS NOT NULL)::int AS mitre_tagged,
            COUNT(*) FILTER (WHERE type != 'DEFENDER_ACTION')::int AS attacker_events,
            COUNT(*) FILTER (WHERE type = 'LLM_PROBING')::int AS injection_blocked,
            COUNT(DISTINCT session_id) FILTER (WHERE type = 'AI_AGENT')::int AS ai_agent_sessions,
            COALESCE(SUM(COALESCE(delay_ms, 0)), 0)::bigint AS added_dwell_ms
        FROM events
        """
    )
    r_row = await pool.fetchrow(
        """
        SELECT
            COUNT(*) FILTER (WHERE status = 'PENDING')::int AS pending_rules,
            COUNT(*) FILTER (WHERE status = 'APPLIED')::int AS applied_rules,
            COUNT(*) FILTER (WHERE status = 'ROLLED_BACK')::int AS rolled_back_rules,
            COUNT(*) FILTER (WHERE status = 'FAILED')::int AS failed_rules
        FROM rules
        """
    )
    c_row = await pool.fetchrow(
        """
        SELECT
            COUNT(*)::int AS total_canaries,
            COUNT(*) FILTER (WHERE triggered)::int AS triggered_canaries,
            COALESCE(SUM(hit_count), 0)::int AS total_canary_hits
        FROM canaries
        """
    )
    attacker_events = int(e_row["attacker_events"] or 0)
    mitre_pct = round(100.0 * int(e_row["mitre_tagged"] or 0) / attacker_events, 1) if attacker_events else 0.0
    shell_cmds = int(e_row["shell_cmds"] or 0)
    cache_hit_pct = round(100.0 * int(e_row["shell_cache"] or 0) / shell_cmds, 1) if shell_cmds else 0.0
    secs = await pool.fetchval(
        """
        SELECT COALESCE(SUM(LEAST(GREATEST(EXTRACT(EPOCH FROM (COALESCE(ended_at, last_active_at) - started_at)), 0), 7200)), 0)::float
        FROM sessions WHERE NOT (ip LIKE ANY($1::text[]))
        """,
        [p + "%" for p in DEMO_IP_PREFIXES],
    )
    minutes = round(float(secs or 0) / 60.0, 1)
    low_rate, high_rate = 50.0, 150.0
    return {
        "effort": {
            "attacker_minutes": minutes,
            "est_cost_usd_low": round(minutes / 60.0 * low_rate, 2),
            "est_cost_usd_high": round(minutes / 60.0 * high_rate, 2),
            "assumptions": [
                f"Attacker time is valued at ${low_rate:.0f} to ${high_rate:.0f} per hour (an assumption, not a measurement).",
                "Minutes are session start to last activity, each session capped at 2 hours; guided-demo sessions are excluded.",
                "This is time spent on the decoy, not a loss estimate for a real system.",
            ],
        },
        "sessions": dict(s_row),
        "events": {
            **dict(e_row),
            "mitre_coverage_pct": mitre_pct,
            "shell_cache_hit_pct": cache_hit_pct,
        },
        "rules": dict(r_row),
        "canaries": dict(c_row),
    }


async def sweep_stale_sessions(
    pool: asyncpg.Pool,
    *,
    max_time_s: int = 1800,
    idle_s: int = 900,
) -> list[dict[str, Any]]:
    """Auto-stop sessions that exceed MAX_TIME or IDLE thresholds."""
    rows = await pool.fetch(
        """
        UPDATE sessions
        SET ended_at = now(),
            end_reason = CASE
                WHEN started_at < now() - make_interval(secs => $1) THEN 'MAX_TIME'
                ELSE 'IDLE'
            END
        WHERE ended_at IS NULL
          AND blocked = FALSE
          AND (
              started_at < now() - make_interval(secs => $1::int)
              OR last_active_at < now() - make_interval(secs => $2::int)
          )
        RETURNING id, ip, surface, actor, depth, blocked, ended_at, end_reason
        """,
        max(60, int(max_time_s)),
        max(60, int(idle_s)),
    )
    return [_serialize_row(r) for r in rows]
