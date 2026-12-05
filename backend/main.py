"""BearTrap Decoy Engine - surfaces, session/event logging, WS terminal and the authenticated defender feed."""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import database
import pipeline
from config import load_settings
from defender_auth import (
    DEFENDER_ROUTER,
    cookie_secure,
    defender_authenticated,
    defender_request_ok,
    require_defender,
)
from middleware import canaries, fingerprint, intent, llm_guard, profiler, provenance, sqldata, sysinfo
from middleware.autovax import AutoVaccinator
from middleware.demo_runner import DemoRunner
from middleware.dungeon_master import DB_SYSTEM_PROMPT, SYSTEM_PROMPT, DungeonMaster, attacker_key_for
from middleware.llm_adapter import build_router
from middleware.vaccinator import Vaccinator, build_iptables_snippet, is_allowlisted_ip
from middleware.vfs import Seed
from routes import decoys as decoy_routes
from routes import defense as defense_routes
from routes import reality as reality_routes
from routes import learn as learn_routes
from routes import demo as demo_routes
from routes import fincore as fincore_routes
from middleware.fincore_router import FincoreRouter
from middleware.fincore_rules import FincoreRules
from ws_manager import DashboardHub

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("beartrap.engine")

settings = load_settings()

MAX_WS_FRAME_CHARS = 8192
MAX_COMMANDS_PER_CONNECTION = 5000
DECOY_COOKIE_MAX_AGE_S = 7 * 24 * 3600


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.pool = await database.init_pool(settings.database_url)
    sqldata.set_honeytoken_key(settings.cookie_secret)
    app.state.hub = DashboardHub()
    router = build_router(
        provider=settings.llm_provider, fallback=settings.llm_fallback,
        ollama_url=settings.ollama_url, ollama_model=settings.ollama_model,
        gemini_api_key=settings.gemini_api_key, gemini_model=settings.gemini_model,
        ollama_timeout_s=settings.ollama_timeout_s, gemini_timeout_s=settings.gemini_timeout_s,
    )
    app.state.router = router
    app.state.dm = DungeonMaster(
        pool=app.state.pool, seed=Seed.load(settings.fs_seed_path), ghost=sysinfo.GhostData(settings.ghost_dir),
        router=router, llm_calls_per_session=settings.llm_calls_per_session,
        guard=llm_guard.LlmGuard(
            secrets=(settings.gemini_api_key, settings.dash_token, settings.cookie_secret, _db_password(settings.database_url)),
            prompts=(SYSTEM_PROMPT, DB_SYSTEM_PROMPT),
            budget=llm_guard.LlmBudget(settings.llm_per_ip_per_min, settings.llm_global_per_min, settings.llm_daily_cap),
        ),
    )
    app.state.mitre = profiler.MitreMapper()
    app.state.vaccinator = Vaccinator(exchange_dir=settings.exchange_dir)
    app.state.demo = DemoRunner()
    app.state.autovax = AutoVaccinator(
        pool=app.state.pool, hub=app.state.hub, vaccinator=app.state.vaccinator,
        enabled_default=settings.auto_apply, cap_per_hour=settings.auto_apply_per_hour,
        probe_base=settings.gateway_probe_url or None,
    )
    app.state.autovax.start_sweeper()
    app.state.fincore = FincoreRouter(
        settings.fincore_exchange_dir,
        auto_route=settings.fincore_auto_route_high_confidence,
        ttl_s=settings.fincore_hostile_ttl_s,
    )
    app.state.fincore.start_sweeper()
    app.state.fincore_rules = FincoreRules(settings.fincore_exchange_dir)
    await canaries.ensure_planted_credentials(app.state.pool)
    app.state.warmup = asyncio.create_task(_warmup_llm(router))
    app.state.sweeper = asyncio.create_task(_session_sweeper(app))
    log.info("engine started (llm=%s+%s, demo_mode=%s)", settings.llm_provider, settings.llm_fallback, settings.demo_mode)
    if settings.demo_mode:
        log.warning("DEMO_MODE is ON: X-Demo-Client-IP is trusted. Never enable it on an exposed deployment.")
    try:
        yield
    finally:
        app.state.warmup.cancel()
        app.state.sweeper.cancel()
        await app.state.autovax.stop()
        await app.state.fincore.stop()
        await app.state.demo.stop()
        await router.aclose()
        await app.state.pool.close()


async def _session_sweeper(app: FastAPI) -> None:
    """Periodically auto-stop sessions that exceed MAX_TIME or IDLE."""
    while True:
        await asyncio.sleep(30)
        try:
            ended = await database.sweep_stale_sessions(
                app.state.pool,
                max_time_s=settings.session_max_time_s,
                idle_s=settings.session_idle_s,
            )
            for s in ended:
                await app.state.hub.broadcast("session_updated", s["id"], s)
        except asyncio.CancelledError:
            return
        except Exception:
            log.warning("session sweeper error")


def _db_password(url: str) -> str:
    """Password part of a postgres URL (so the scrubber can keep it out of any prompt)."""
    m = re.match(r"^[a-z+]+://[^:/@]+:([^@]+)@", url or "")
    return m.group(1) if m else ""


async def _warmup_llm(router: Any) -> None:
    """Load the local model into memory in the background so the first attacker command is not slow."""
    slot = getattr(router, "_primary", None)
    adapter = getattr(slot, "adapter", None)
    if adapter is not None and hasattr(adapter, "warmup"):
        try:
            await adapter.warmup()
        except Exception:  # never block start-up on the LLM
            log.warning("llm warm-up failed")


# Interactive docs / OpenAPI schema are disabled: they would advertise the API surface.
app = FastAPI(
    title="BearTrap Decoy Engine",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def _validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    """Generic 400 instead of FastAPI/pydantic's verbose 422 body (which would fingerprint the framework)."""
    return JSONResponse({"detail": "Bad Request"}, status_code=400)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=256)
    password: str = Field(..., min_length=0, max_length=256)


class BreadcrumbRequest(BaseModel):
    kind: str = Field("file", pattern="^(file|credential|host)$")
    path: str | None = Field(None, max_length=200)
    label: str | None = Field(None, max_length=100)
    content: str | None = Field(None, max_length=2000)


class EndSessionRequest(BaseModel):
    block: bool = False


@app.get("/healthz")
async def liveness() -> dict[str, str]:
    """Process liveness only (used by the Docker healthcheck). Does not touch dependencies."""
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Health (defender only)
# ---------------------------------------------------------------------------


async def _check_database() -> dict[str, Any]:
    try:
        return await database.check_schema(app.state.pool)
    except Exception as exc:  # report, never crash the health endpoint
        return {"ok": False, "error": type(exc).__name__}


def _check_ghost() -> dict[str, Any]:
    """Decoy liveness = Ghost Admin heartbeat, read from the read-only shared volume (the decoy has no network)."""
    path = os.path.join(settings.ghost_dir, "heartbeat.log")
    try:
        age = time.time() - os.stat(path).st_mtime
    except OSError as exc:
        return {"ok": False, "error": type(exc).__name__}
    return {"ok": age <= settings.ghost_max_age_s, "age_s": round(age, 1)}


def _check_volumes() -> dict[str, bool]:
    """Ghost volume must be mounted read-only for the engine; exchange volume must be writable."""
    try:
        ghost_ro = bool(os.statvfs(settings.ghost_dir).f_flag & os.ST_RDONLY)
    except OSError:
        ghost_ro = False
    return {
        "ghost_readonly": ghost_ro,
        "exchange_writable": os.access(settings.exchange_dir, os.W_OK),
    }


@app.get("/api/health", dependencies=[Depends(require_defender)])
async def health() -> JSONResponse:
    """Aggregate dependency health. Defender-side only (not routed on the attacker-facing port)."""
    database_status = await _check_database()
    ghost_status = _check_ghost()
    volumes = _check_volumes()
    ok = (
        database_status["ok"]
        and ghost_status["ok"]
        and volumes["ghost_readonly"]
        and volumes["exchange_writable"]
    )
    body = {
        "status": "ok" if ok else "degraded",
        "database": database_status,
        "ghost": ghost_status,
        "volumes": volumes,
        "llm": {
            "provider": settings.llm_provider,
            "fallback": settings.llm_fallback,
            "configured": settings.llm_configured,
            "up": await app.state.router.probe(),
            "status": app.state.router.status(),
        },
    }
    return JSONResponse(body, status_code=200 if ok else 503)


# ---------------------------------------------------------------------------
# Attacker-facing routes (exposed via nginx/conf.d/decoy.conf). Paths deliberately look like an ordinary app.
# ---------------------------------------------------------------------------


def _set_decoy_cookie(res: Response, session_id: str, *, authenticated: bool, secure: bool = False) -> None:
    res.set_cookie(
        key=pipeline.DECOY_COOKIE_NAME,
        value=pipeline.sign_cookie(session_id, settings.cookie_secret, authenticated=authenticated),
        max_age=DECOY_COOKIE_MAX_AGE_S,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )


async def _new_session(ip: str, ua: str, surface: str) -> tuple[dict[str, Any], bool]:
    """New session whose attacker world is derived from its own id (the signed cookie carries that id)."""
    sid = str(uuid.uuid4())
    return await database.create_session(
        app.state.pool, ip, ua, surface, session_id=sid, attacker_key=attacker_key_for(sid, ip, ua)
    )


async def _resolve_or_create_portal_session(request: Request, ip: str) -> tuple[dict[str, Any], bool]:
    ua = request.headers.get("user-agent", "")
    parsed = pipeline.verify_cookie(
        request.cookies.get(pipeline.DECOY_COOKIE_NAME),
        settings.cookie_secret,
    )
    if parsed:
        cookie_sid, _ = parsed
        existing = await database.get_session(app.state.pool, cookie_sid)
        if existing:
            return existing, False
    return await _new_session(ip, ua, "ADMIN_PORTAL")


async def _check_engine_vaccine(payload: str) -> dict[str, Any] | None:
    if not payload:
        return None
    # Rules the engine applied by itself protect the gateway only. Inside the decoy a recognised attacker is diverted deeper,
    # never cut off; only rules a person approved also act on the decoy's own input.
    applied = [r for r in await database.list_applied_rules(app.state.pool) if not r.get("auto")]
    return app.state.vaccinator.matches_applied(payload, applied)


async def _map_mitre(event_type: str, input_payload: str) -> tuple[str | None, str | None]:
    mid, mname = app.state.mitre.map_static(event_type, input_payload)
    if mid:
        return mid, mname
    if event_type == "SHELL_CMD" and input_payload.strip():
        return await app.state.mitre.map_event(event_type, input_payload, router=None)
    return None, None


async def _post_event_intelligence(
    session: dict[str, Any],
    *,
    event_type: str,
    input_payload: str,
    secrets_hint: list[str] | None = None,
    emit_cred_event: bool = True,
) -> None:
    """Run vaccinator detection, credential canary matching, and live profiling after an event."""
    pool = app.state.pool
    hub = app.state.hub
    sid = session["id"]

    # 1. Auto-Vaccination signature detection (creates PENDING rule, does not block until approved)
    det = app.state.vaccinator.detect(input_payload, ip=session.get("ip"))
    if det is not None:
        rule, created = await database.create_rule_if_new(
            pool,
            session_id=sid,
            attack=det.attack,
            signature=det.signature,
            nginx_rule=det.nginx_rule,
            iptables_rule=det.iptables_rule,
        )
        if created:
            await hub.broadcast("rule_created", sid, rule)
            app.state.autovax.schedule(rule, session)
        elif rule.get("status") == "APPLIED":
            await app.state.autovax.renew(rule)
        elif rule.get("status") == "PENDING" and (not rule.get("hold_reason") or str(rule["hold_reason"]).startswith("hourly")):
            app.state.autovax.schedule(rule, session)  # it was only waiting (paused, or the hourly cap was full)
        # The same learned rule for the REAL server: always held until a person approves it (never auto-applied).
        real_rule, real_created = await database.create_rule_if_new(
            pool,
            session_id=sid,
            attack=det.attack,
            signature=det.signature,
            nginx_rule=det.nginx_rule,
            iptables_rule=det.iptables_rule,
            target="real",
        )
        if real_created:
            await hub.broadcast("rule_created", sid, real_rule)
            app.state.autovax.schedule(real_rule, session)

    # 2. Credential canary check (planted fake passwords / API keys)
    candidates = list(secrets_hint or []) + canaries.extract_secrets_from_text(input_payload)
    matched_cred = await canaries.check_credential_use(
        pool,
        secrets_to_check=candidates,
        ip=session.get("ip") or "0.0.0.0",
        user_agent=session.get("user_agent") or "",
    )
    if matched_cred is not None:
        await app.state.fincore.report(session.get("ip"), "honeytoken", "planted credential used")  # pending until a defender approves
        ms = await database.record_milestone(
            pool, sid, "CRED_USED", f"canary:{matched_cred['placement']}", 12
        )
        if ms:
            session["depth"] = ms["depth"]
            await hub.broadcast("milestone", sid, {**ms, "ip": session.get("ip")})
        if emit_cred_event:
            mid, mname = app.state.mitre.map_static("CRED_USE", input_payload)
            await pipeline.record_and_broadcast(
                pool,
                hub,
                session,
                event_type="CRED_USE",
                input_payload=f"Credential canary matched: {matched_cred['filename']}",
                response_text=f"Placement: {matched_cred['placement']}",
                source="STATIC",
                started_monotonic=time.monotonic(),
                latency_ms=0,
                mitre_id=mid or "T1078",
                mitre_name=mname or "Valid Accounts",
            )
        await hub.broadcast(
            "canary_alert",
            sid,
            {
                "severity": "CRITICAL",
                "canary": matched_cred,
                "ip": session.get("ip"),
                "message": f"Credential canary triggered ({matched_cred['filename']} from {matched_cred['placement']})",
            },
        )

    # 3. Live bot-vs-human profiling
    ev_rows = await database.list_session_events_ordered(pool, sid, limit=60, latest=True)
    prof = profiler.classify_session(ev_rows, session.get("user_agent"))
    prev_actor = session.get("actor", "UNKNOWN")
    if prof.actor != prev_actor:
        await database.update_session_actor(pool, sid, prof.actor)
        session["actor"] = prof.actor
    if prof.actor != "UNKNOWN" or prof.actor != prev_actor:
        await hub.broadcast(
            "profile_updated",
            sid,
            prof.as_dict(),
        )


@app.post("/api/v1/auth/login")
async def portal_login(body: LoginRequest, request: Request) -> JSONResponse:
    t0 = time.monotonic()
    ip = pipeline.extract_client_ip(
        request.headers,
        request.client.host if request.client else None,
        demo_mode=settings.demo_mode,
    )
    if await database.is_ip_blocked(app.state.pool, ip):
        return JSONResponse({"ok": False, "detail": "Access denied"}, status_code=403)

    username_clean = pipeline.clean_db_text(body.username, 256)
    password_clean = pipeline.clean_db_text(body.password, 256)
    if await _check_engine_vaccine(f"{username_clean} {password_clean}"):
        return JSONResponse({"ok": False, "detail": "Request blocked by security policy"}, status_code=403)

    session, created = await _resolve_or_create_portal_session(request, ip)
    if session["blocked"]:
        return JSONResponse({"ok": False, "detail": "Access denied"}, status_code=403)
    if created:
        await app.state.hub.broadcast("session_created", session["id"], session)

    accepted = pipeline.is_decoy_auth_accepted(username_clean, password_clean)
    input_summary = f"POST /api/v1/auth/login user={username_clean} pass={password_clean}"
    resp_summary = "200 OK - Authenticated" if accepted else "401 Unauthorized - Invalid credentials"
    mid, mname = await _map_mitre("LOGIN_ATTEMPT", f"{username_clean} {password_clean}")

    await pipeline.record_and_broadcast(
        app.state.pool,
        app.state.hub,
        session,
        event_type="LOGIN_ATTEMPT",
        input_payload=input_summary,
        response_text=resp_summary,
        source="STATIC",
        started_monotonic=t0,
        mitre_id=mid,
        mitre_name=mname,
    )
    if accepted:
        ms = await database.record_milestone(app.state.pool, session["id"], "LOGIN_BYPASS", "portal:auth", 10)
        if ms:
            session["depth"] = ms["depth"]
            await app.state.hub.broadcast("milestone", session["id"], {**ms, "ip": session["ip"]})

    await _post_event_intelligence(
        session,
        event_type="LOGIN_ATTEMPT",
        input_payload=f"{username_clean} {password_clean}",
        secrets_hint=[password_clean] if password_clean else None,
    )

    if not accepted:
        res: JSONResponse = JSONResponse(
            {"ok": False, "detail": "Invalid username or password"},
            status_code=401,
        )
    else:
        res = JSONResponse({"ok": True, "session_id": session["id"], "username": username_clean.strip()})
    _set_decoy_cookie(res, session["id"], authenticated=accepted, secure=cookie_secure(request))
    return res


@app.post("/api/v1/auth/logout")
async def portal_logout() -> JSONResponse:
    res = JSONResponse({"ok": True})
    res.delete_cookie(key=pipeline.DECOY_COOKIE_NAME, path="/")
    return res


@app.get("/api/v1/console/overview")
async def portal_overview(request: Request) -> JSONResponse:
    t0 = time.monotonic()
    parsed = pipeline.verify_cookie(
        request.cookies.get(pipeline.DECOY_COOKIE_NAME),
        settings.cookie_secret,
    )
    if not parsed or not parsed[1]:
        raise HTTPException(status_code=401, detail="Authentication required")

    sid = parsed[0]
    session = await database.get_session(app.state.pool, sid)
    if not session or session["blocked"]:
        raise HTTPException(status_code=401, detail="Session expired or revoked")

    payload = {"session_id": sid, **pipeline.DECOY_DASHBOARD_PAYLOAD}
    mid, mname = await _map_mitre("HTTP_PROBE", "GET /api/v1/console/overview")
    await pipeline.record_and_broadcast(
        app.state.pool,
        app.state.hub,
        session,
        event_type="HTTP_PROBE",
        input_payload="GET /api/v1/console/overview",
        response_text="200 OK - Internal console metadata served",
        source="STATIC",
        started_monotonic=t0,
        mitre_id=mid,
        mitre_name=mname,
    )
    await _post_event_intelligence(
        session,
        event_type="HTTP_PROBE",
        input_payload=str(request.url.path) + (("?" + str(request.url.query)) if request.url.query else ""),
    )
    return JSONResponse(payload)


@app.get("/api/v1/files/{filename:path}")
async def download_bait_file(filename: str, request: Request) -> Response:
    t0 = time.monotonic()
    if await _check_engine_vaccine(filename):
        raise HTTPException(status_code=403, detail="Access denied")

    parsed = pipeline.verify_cookie(
        request.cookies.get(pipeline.DECOY_COOKIE_NAME),
        settings.cookie_secret,
    )
    if not parsed or not parsed[1]:
        raise HTTPException(status_code=401, detail="Authentication required")

    sid = parsed[0]
    session = await database.get_session(app.state.pool, sid)
    if not session or session["blocked"]:
        raise HTTPException(status_code=401, detail="Session expired or revoked")

    if filename not in canaries.ALLOWED_BAIT_FILES:
        # Path traversal / probing on the file endpoint still gets logged and checked by vaccinator
        mid, mname = await _map_mitre("HTTP_PROBE", filename)
        await pipeline.record_and_broadcast(
            app.state.pool,
            app.state.hub,
            session,
            event_type="HTTP_PROBE",
            input_payload=f"GET /api/v1/files/{filename}",
            response_text="404 Not Found",
            source="STATIC",
            started_monotonic=t0,
            mitre_id=mid,
            mitre_name=mname,
        )
        await _post_event_intelligence(session, event_type="HTTP_PROBE", input_payload=filename)
        raise HTTPException(status_code=404, detail="File not found")

    raw_host = request.headers.get("host", "").strip()
    safe_host = raw_host if raw_host and all(c.isalnum() or c in ".-:" for c in raw_host) else ""
    base_url = f"{request.url.scheme}://{safe_host}" if safe_host else ""
    data, media_type, canary = await canaries.build_bait_download(
        app.state.pool,
        session_id=sid,
        filename=filename,
        base_url=base_url,
    )
    mid, mname = await _map_mitre("FILE_DOWNLOAD", filename)
    await pipeline.record_and_broadcast(
        app.state.pool,
        app.state.hub,
        session,
        event_type="FILE_DOWNLOAD",
        input_payload=f"GET /api/v1/files/{filename}",
        response_text=f"200 OK - Served {filename} ({len(data)} bytes, beacon={canary['id']})",
        source="STATIC",
        started_monotonic=t0,
        mitre_id=mid,
        mitre_name=mname,
    )
    await _post_event_intelligence(session, event_type="FILE_DOWNLOAD", input_payload=filename)
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@app.get("/s/{beacon_path}")
async def canary_beacon(beacon_path: str, request: Request) -> Response:
    t0 = time.monotonic()
    is_gif = beacon_path.endswith(".gif")
    raw_id = beacon_path[:-4] if is_gif else beacon_path
    try:
        canary_uuid = str(uuid.UUID(raw_id))
    except ValueError:
        if is_gif:
            return Response(content=canaries.TRANSPARENT_GIF, media_type="image/gif", headers={"Cache-Control": "no-store"})
        raise HTTPException(status_code=404, detail="Not Found")

    ip = pipeline.extract_client_ip(
        request.headers,
        request.client.host if request.client else None,
        demo_mode=settings.demo_mode,
    )
    ua = request.headers.get("user-agent", "")
    canary = await database.trigger_canary_by_id(app.state.pool, canary_uuid, hit_ip=ip, hit_ua=ua)
    if canary is not None:
        await app.state.fincore.report(ip, "honeytoken", "canary beacon opened")
        sess_id = canary.get("session_id")
        if sess_id:
            sess = await database.get_session(app.state.pool, sess_id)
            if sess:
                mid, mname = await _map_mitre("CANARY_HIT", canary["placement"] or canary["filename"])
                await pipeline.record_and_broadcast(
                    app.state.pool,
                    app.state.hub,
                    sess,
                    event_type="CANARY_HIT",
                    input_payload=f"GET /s/{beacon_path} ({canary['placement']})",
                    response_text=f"Canary {canary['kind']} triggered by {ip}",
                    source="STATIC",
                    started_monotonic=t0,
                    mitre_id=mid,
                    mitre_name=mname,
                )
                ms = await database.record_milestone(
                    app.state.pool, sess_id, "BAIT_OPENED", canary["placement"] or canary["filename"], 10
                )
                if ms:
                    sess["depth"] = ms["depth"]
                    await app.state.hub.broadcast("milestone", sess_id, {**ms, "ip": ip})
                ended = await database.end_session(app.state.pool, sess_id, "HIGH_VALUE")
                if ended:
                    await app.state.hub.broadcast("session_updated", sess_id, ended)
        await app.state.hub.broadcast(
            "canary_alert",
            sess_id or "",
            {
                "severity": "CRITICAL",
                "canary": canary,
                "ip": ip,
                "user_agent": ua,
                "message": f"{canary['kind']} canary triggered: {canary['filename']} ({canary['placement']})",
            },
        )

    if is_gif:
        return Response(
            content=canaries.TRANSPARENT_GIF,
            media_type="image/gif",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )
    return JSONResponse({"status": "ok", "receipt": canary_uuid}, headers={"Cache-Control": "no-store"})


@app.post("/api/v1/shell/session")
async def create_terminal_session(request: Request) -> JSONResponse:
    """Create (or continue) the visitor's session and bind it to the signed cookie.

    A visitor who already has a valid session cookie keeps that session (and its authenticated flag), so the
    terminal opened from the console belongs to the same session. The cookie is what authorises the terminal
    WebSocket: knowing a session id is not enough.
    """
    ip = pipeline.extract_client_ip(
        request.headers,
        request.client.host if request.client else None,
        demo_mode=settings.demo_mode,
    )
    if await database.is_ip_blocked(app.state.pool, ip):
        raise HTTPException(status_code=403, detail="Access denied")

    parsed = pipeline.verify_cookie(
        request.cookies.get(pipeline.DECOY_COOKIE_NAME),
        settings.cookie_secret,
    )
    session: dict[str, Any] | None = None
    created = False
    authenticated = False
    if parsed:
        existing = await database.get_session(app.state.pool, parsed[0])
        if existing and not existing["blocked"]:
            session, authenticated = existing, parsed[1]
    if session is None:
        ua = request.headers.get("user-agent", "")
        session, created = await _new_session(ip, ua, "TERMINAL")
        if created:
            await app.state.hub.broadcast("session_created", session["id"], session)

    res = JSONResponse({"session_id": session["id"]})
    _set_decoy_cookie(res, session["id"], authenticated=authenticated, secure=cookie_secure(request))
    return res


@app.websocket("/ws/shell/{session_id}")
async def ws_terminal(websocket: WebSocket, session_id: str) -> None:
    try:
        sid = str(uuid.UUID(session_id))
    except ValueError:
        await websocket.close(code=1008)
        return

    ip = pipeline.extract_client_ip(
        websocket.headers,
        websocket.client.host if websocket.client else None,
        demo_mode=settings.demo_mode,
    )
    if await database.is_ip_blocked(app.state.pool, ip):
        await websocket.close(code=1008)
        return

    parsed_cookie = pipeline.verify_cookie(
        websocket.cookies.get(pipeline.DECOY_COOKIE_NAME),
        settings.cookie_secret,
    )
    cookie_matches = bool(parsed_cookie and parsed_cookie[0] == sid)

    existing = await database.session_state(app.state.pool, sid)
    if existing:
        # Joining an existing session requires the signed cookie issued for it. The client IP is NOT enough:
        # behind Docker/NAT many visitors share one address.
        if existing["blocked"] or existing["ip_blocked"] or not cookie_matches:
            await websocket.close(code=1008)
            return
        session, created = existing, False
        if not session.get("attacker_key"):
            session["attacker_key"] = attacker_key_for(sid, ip, websocket.headers.get("user-agent", ""))
            await database.attach_session_world(app.state.pool, sid, session["attacker_key"])
    else:
        ua = websocket.headers.get("user-agent", "")
        session, created = await database.create_session(
            app.state.pool, ip, ua, "TERMINAL", session_id=sid, attacker_key=attacker_key_for(None, ip, ua)
        )
        if session["id"] != sid:  # per-IP session cap reached: refuse instead of attaching to another session
            await websocket.close(code=1013)
            return

    await websocket.accept()
    if created:
        await app.state.hub.broadcast("session_created", session["id"], session)

    dm: DungeonMaster = app.state.dm
    shell = None
    try:
        shell, visit = await dm.open_shell(session, session["attacker_key"], ip=ip)
        if visit["returning"]:
            await app.state.hub.broadcast("returning_visitor", sid, {"visits": visit["visits"], "ip": ip})
        await websocket.send_text(dm.banner(shell).replace("\r\n", "\n").replace("\n", "\r\n") + shell.prompt)
        handled = 0

        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                return

            raw = message.get("text")
            if raw is None:  # binary frames are ignored (bounded), never decoded
                if len(message.get("bytes") or b"") > MAX_WS_FRAME_CHARS:
                    await websocket.close(code=1009)
                    return
                continue
            if len(raw) > MAX_WS_FRAME_CHARS:
                await websocket.close(code=1009)
                return

            handled += 1
            if handled > MAX_COMMANDS_PER_CONNECTION:
                await websocket.close(code=1008)
                return

            # Re-check block / end status on every command (the defender may block or end while the socket is open).
            current = await database.session_state(app.state.pool, sid)
            if not current or current["blocked"] or current["ip_blocked"] or current.get("end_reason") in ("DEFENDER", "BLOCKED", "MAX_TIME", "IDLE"):
                await websocket.send_text("\r\nSession terminated by administrator.\r\n")
                await websocket.close(code=1008)
                return
            current["attacker_key"] = session["attacker_key"]
            shell.session = current

            t0 = time.monotonic()
            cmd = raw
            if raw.lstrip().startswith("{"):
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict) and "cmd" in parsed:
                        val = parsed["cmd"]
                        cmd = "" if val is None else str(val)
                except json.JSONDecodeError:
                    pass

            cmd_clean = pipeline.clean_db_text(cmd.rstrip("\r\n"), 4096)
            if not cmd_clean.strip() and shell.pending is None:
                await websocket.send_text(shell.prompt)
                continue

            if await _check_engine_vaccine(cmd_clean):
                await websocket.send_text("\r\nConnection closed by security policy.\r\n")
                await websocket.close(code=1008)
                return

            reply = await dm.run_line(shell, cmd_clean, defer_delay=True)
            mid, mname = await _map_mitre("SHELL_CMD", cmd_clean)
            event = await pipeline.record_and_broadcast(
                app.state.pool,
                app.state.hub,
                current,
                event_type="SHELL_CMD",
                input_payload=(f"[{reply.node}] {cmd_clean}" if len(getattr(reply, 'node_path', ()) or ()) > 1 else cmd_clean),
                response_text=reply.body.replace("\r\n", "\n").strip() or "(no output)",
                source=reply.source,
                started_monotonic=t0,
                command_class=reply.command_class,
                delay_ms=reply.delay_ms,
                latency_ms=reply.latency_ms,
                mitre_id=mid,
                mitre_name=mname,
            )
            for kind in ("persistence", "cred_use"):
                if kind in reply.notes:
                    ev_t = "PERSISTENCE" if kind == "persistence" else "CRED_USE"
                    sub_mid, sub_mname = await _map_mitre(ev_t, cmd_clean)
                    await pipeline.record_and_broadcast(
                        app.state.pool, app.state.hub, current,
                        event_type=ev_t,
                        input_payload=cmd_clean, response_text="", source="STATIC", started_monotonic=t0,
                        command_class=reply.command_class, delay_ms=0, latency_ms=0,
                        mitre_id=sub_mid, mitre_name=sub_mname,
                    )
            if "ai_agent" in reply.notes:
                await pipeline.record_and_broadcast(
                    app.state.pool, app.state.hub, current,
                    event_type="AI_AGENT",
                    input_payload=cmd_clean[:200],
                    response_text="Followed an instruction written for AI agents in readme_temp.txt: an automated assistant is likely driving this session.",
                    source="STATIC", started_monotonic=t0, command_class=reply.command_class, delay_ms=0, latency_ms=0,
                    mitre_id=None, mitre_name=None,
                )
            if "llm_probing" in reply.notes:
                # The attacker saw a plain shell error; the defender sees the redacted attempt and why it was stopped.
                await pipeline.record_and_broadcast(
                    app.state.pool, app.state.hub, current,
                    event_type="LLM_PROBING",
                    input_payload=llm_guard.redact_for_dashboard(cmd_clean),
                    response_text="Blocked before reaching the model: " + (shell.probe_info or "injection wording"),
                    source="STATIC", started_monotonic=t0, command_class=reply.command_class, delay_ms=0, latency_ms=0,
                    mitre_id=None, mitre_name=None,
                )
            for m in reply.milestones:
                await app.state.hub.broadcast("milestone", sid, {**m, "ip": current["ip"], "event_id": event["id"]})

            await _post_event_intelligence(
                current,
                event_type="SHELL_CMD",
                input_payload=cmd_clean,
                secrets_hint=[reply.submitted_secret] if reply.submitted_secret else None,
                emit_cred_event=("cred_use" not in reply.notes),
            )

            if reply.sleep_s > 0:
                await asyncio.sleep(reply.sleep_s)  # the tarpit: the attacker waits, the defender already saw the command
            await websocket.send_text(reply.output)
            if reply.close:
                await websocket.close(code=1000)
                return
    except WebSocketDisconnect:
        return
    except Exception:
        # One bad frame or a transient DB error must not leak a stack trace to the attacker or the log flood.
        log.exception("terminal websocket error (session %s)", sid)
        with contextlib.suppress(Exception):
            await websocket.close(code=1011)
    finally:
        if shell is not None:
            dm.close_shell(shell)


# ---------------------------------------------------------------------------
# Defender-facing routes (exposed ONLY via nginx/conf.d/dashboard.conf on 127.0.0.1:8081). All authenticated.
# ---------------------------------------------------------------------------


@app.get("/api/sessions", dependencies=[Depends(require_defender)])
async def api_sessions(
    limit: int = Query(50, ge=1, le=200),
    actor: str | None = Query(None),
    blocked: bool | None = Query(None),
) -> dict[str, Any]:
    rows = await database.list_sessions(app.state.pool, limit=limit, actor=actor, blocked=blocked)
    return {"sessions": rows}


@app.get("/api/events", dependencies=[Depends(require_defender)])
async def api_events(
    limit: int = Query(100, ge=1, le=500),
    session_id: str | None = Query(None),
) -> dict[str, Any]:
    if session_id is not None:
        try:
            session_id = str(uuid.UUID(session_id))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid session_id") from exc
    rows = await database.list_recent_events(app.state.pool, limit=limit, session_id=session_id)
    return {"events": rows}


@app.get("/api/milestones", dependencies=[Depends(require_defender)])
async def api_milestones(limit: int = Query(500, ge=1, le=1000)) -> dict[str, Any]:
    return {"milestones": await database.list_milestones(app.state.pool, limit=limit)}


def _parse_uuid(value: str, label: str = "session_id") -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {label}") from exc


@app.get("/api/sessions/{session_id}", dependencies=[Depends(require_defender)])
async def api_session_dossier(session_id: str) -> dict[str, Any]:
    sid = _parse_uuid(session_id)
    session = await database.get_session(app.state.pool, sid)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    events = await database.list_session_events_ordered(app.state.pool, sid, limit=500)
    milestones = await database.list_session_milestones(app.state.pool, sid)
    can_rows = await database.list_canaries(app.state.pool, session_id=sid)
    rule_rows = await database.list_rules(app.state.pool, session_id=sid)
    prof = profiler.classify_session(events, session.get("user_agent"))
    verdict = session.get("verdict") or profiler.compute_verdict(events, milestones, can_rows, rule_rows)

    mitre_counts: dict[str, dict[str, Any]] = {}
    for ev in events:
        mid = ev.get("mitre_id")
        if mid and mid != "T0000":
            entry = mitre_counts.setdefault(mid, {"id": mid, "name": ev.get("mitre_name") or mid, "count": 0})
            entry["count"] += 1

    world = (
        await database.load_world(app.state.pool, session["attacker_key"])
        if session.get("attacker_key")
        else {"files": {}, "records": {}, "visits": 1}
    )
    cmds = [str(e.get("input") or "") for e in events if e.get("type") == "SHELL_CMD"]
    own_fp = fingerprint.fingerprint(events)
    returning: list[dict[str, Any]] = []
    if own_fp["features"]["n"] >= 3:
        other_rows = await app.state.pool.fetch(
            """
            SELECT e.session_id::text AS sid, e.input, e.type, e.gap_ms
            FROM events e
            WHERE e.type = 'SHELL_CMD' AND e.session_id IN (
                SELECT id FROM sessions WHERE id <> $1::uuid AND depth >= 3 ORDER BY started_at DESC LIMIT 40)
            ORDER BY e.id ASC LIMIT 4000
            """,
            sid,
        )
        by_sid: dict[str, list[dict[str, Any]]] = {}
        for r in other_rows:
            by_sid.setdefault(r["sid"], []).append(dict(r))
        returning = fingerprint.returning_matches(own_fp, [(k, fingerprint.fingerprint(v)) for k, v in by_sid.items()])
    return {
        "session": session,
        "intent": intent.classify_intent(cmds, [str(m.get("kind") or "") for m in milestones]),
        "provenance_chain": provenance.build_chain(events, can_rows, milestones),
        "fingerprint": {"hash": own_fp["hash"], "note": "coarse behaviour hash, heuristic"},
        "returning_match": [{**m, "note": fingerprint.LABEL} for m in returning],
        "profile": prof.as_dict(),
        "verdict": verdict,
        "milestones": milestones,
        "canaries": can_rows,
        "rules": rule_rows,
        "mitre_summary": sorted(mitre_counts.values(), key=lambda x: -x["count"]),
        "world": {
            "visits": world["visits"],
            "custom_files": len(world["files"]),
        },
    }


@app.get("/api/sessions/{session_id}/replay", dependencies=[Depends(require_defender)])
async def api_session_replay(session_id: str) -> dict[str, Any]:
    sid = _parse_uuid(session_id)
    session = await database.get_session(app.state.pool, sid)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    events = await database.list_session_events_ordered(app.state.pool, sid, limit=500)
    milestones = await database.list_session_milestones(app.state.pool, sid)
    return {"session": session, "events": events, "milestones": milestones}


@app.get("/api/rules", dependencies=[Depends(require_defender)])
async def api_rules(
    status: str | None = Query(None),
    session_id: str | None = Query(None),
    limit: int = Query(200, ge=1, le=500),
) -> dict[str, Any]:
    if session_id is not None:
        session_id = _parse_uuid(session_id)
    return {"rules": await database.list_rules(app.state.pool, status=status, session_id=session_id, limit=limit)}


@app.get("/api/canaries", dependencies=[Depends(require_defender)])
async def api_canaries(
    session_id: str | None = Query(None),
    limit: int = Query(200, ge=1, le=500),
) -> dict[str, Any]:
    if session_id is not None:
        session_id = _parse_uuid(session_id)
    return {"canaries": await database.list_canaries(app.state.pool, session_id=session_id, limit=limit)}


@app.get("/api/metrics", dependencies=[Depends(require_defender)])
async def api_metrics() -> dict[str, Any]:
    return await database.get_metrics(app.state.pool)


@app.post("/api/vaccinate/{rule_id}", dependencies=[Depends(require_defender)])
async def api_vaccinate(rule_id: int) -> JSONResponse:
    rule = await database.get_rule(app.state.pool, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")

    if rule.get("target") == "real":
        # A person approved a real-server rule: it goes to the real-server (Fincore) gateway, never the honeynet one.
        live = await database.list_applied_rules(app.state.pool, "real")
        ok, message = await app.state.fincore_rules.apply([r for r in live if r["id"] != rule_id] + [rule])
    else:
        applied = await database.list_applied_rules(app.state.pool)
        candidate_list = [r for r in applied if r["id"] != rule_id] + [rule]
        ok, message = await app.state.vaccinator.apply_ruleset(candidate_list)

    if ok:
        updated = await database.update_rule_status(app.state.pool, rule_id, "APPLIED")
        await app.state.autovax.audit(rule_id, "approve", "defender", f"{rule['attack']} rule approved by a person")
        await app.state.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
        if rule.get("session_id"):
            sess = await database.get_session(app.state.pool, rule["session_id"])
            if sess:
                await pipeline.record_and_broadcast(
                    app.state.pool,
                    app.state.hub,
                    sess,
                    event_type="DEFENDER_ACTION",
                    input_payload=f"Approved vaccination rule #{rule_id} ({rule['attack']})",
                    response_text=message,
                    source="STATIC",
                    started_monotonic=time.monotonic(),
                    latency_ms=0,
                    mitre_id="T0000",
                    mitre_name="Defender Response",
                )
        return JSONResponse({"ok": True, "rule": updated, "message": message})

    updated = await database.update_rule_status(app.state.pool, rule_id, "FAILED")
    await app.state.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
    return JSONResponse({"ok": False, "detail": message, "rule": updated}, status_code=422)


@app.post("/api/vaccinate/{rule_id}/undo", dependencies=[Depends(require_defender)])
async def api_vaccinate_undo(rule_id: int) -> JSONResponse:
    rule = await database.get_rule(app.state.pool, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")

    if rule.get("target") == "real":
        remaining_real = [r for r in await database.list_applied_rules(app.state.pool, "real") if r["id"] != rule_id]
        ok, message = await app.state.fincore_rules.apply(remaining_real)
    else:
        remaining = [r for r in await database.list_applied_rules(app.state.pool) if r["id"] != rule_id]
        ok, message = await app.state.vaccinator.apply_ruleset(remaining)
    if not ok:
        return JSONResponse({"ok": False, "detail": message}, status_code=422)

    updated = await database.update_rule_status(app.state.pool, rule_id, "ROLLED_BACK")
    await app.state.autovax.audit(rule_id, "undo", "defender", f"{rule['attack']} rule rolled back by a person")
    await app.state.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
    if rule.get("session_id"):
        sess = await database.get_session(app.state.pool, rule["session_id"])
        if sess:
            await pipeline.record_and_broadcast(
                app.state.pool,
                app.state.hub,
                sess,
                event_type="DEFENDER_ACTION",
                input_payload=f"Rolled back vaccination rule #{rule_id} ({rule['attack']})",
                response_text=message,
                source="STATIC",
                started_monotonic=time.monotonic(),
                latency_ms=0,
                mitre_id="T0000",
                mitre_name="Defender Response",
            )
    return JSONResponse({"ok": True, "rule": updated, "message": message})


@app.post("/api/sessions/{session_id}/block", dependencies=[Depends(require_defender)])
async def api_block_session(session_id: str) -> dict[str, Any]:
    sid = _parse_uuid(session_id)
    session = await database.block_session(app.state.pool, sid)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")

    nginx_note = "Engine session & IP block applied"
    ip = session.get("ip")
    if ip and not is_allowlisted_ip(ip):
        applied = await database.list_applied_rules(app.state.pool)
        ok, msg = await app.state.vaccinator.apply_ruleset(applied, extra_lines=[f"deny {ip};"])
        nginx_note = f"IP deny applied ({msg})" if ok else f"Engine block applied (nginx: {msg})"
    else:
        nginx_note = f"Engine block applied (allow-listed IP {ip} kept out of Nginx deny)"

    await pipeline.record_and_broadcast(
        app.state.pool,
        app.state.hub,
        session,
        event_type="DEFENDER_ACTION",
        input_payload=f"Blocked session {sid[:8]} ({ip})",
        response_text=nginx_note,
        source="STATIC",
        started_monotonic=time.monotonic(),
        latency_ms=0,
        mitre_id="T0000",
        mitre_name="Defender Response",
    )
    await app.state.hub.broadcast("session_updated", sid, session)
    return {"ok": True, "session": session, "iptables_rule": build_iptables_snippet(ip), "detail": nginx_note}


@app.post("/api/sessions/{session_id}/breadcrumb", dependencies=[Depends(require_defender)])
async def api_drop_breadcrumb(session_id: str, body: BreadcrumbRequest) -> dict[str, Any]:
    sid = _parse_uuid(session_id)
    session = await database.get_session(app.state.pool, sid)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    akey = session.get("attacker_key")
    if not akey:
        akey = attacker_key_for(sid, session["ip"], session.get("user_agent") or "")
        await database.attach_session_world(app.state.pool, sid, akey)

    canary: dict[str, Any] | None = None
    if body.kind == "credential":
        path = body.path or "/home/admin/.fincore_ops_token"
        secret = canaries.make_breadcrumb_secret()
        label = body.label or "ops_breadcrumb_token"
        canary = await database.get_or_create_canary(
            app.state.pool,
            session_id=sid,
            kind="CREDENTIAL",
            placement=path,
            filename=label,
            secret=secret,
        )
        content = body.content or f"# FinCore internal ops token (do not share)\nAPI_HOST=10.24.8.14\nFINCORE_OPS_TOKEN={canary['secret']}\n"
    elif body.kind == "host":
        path = body.path or "/home/admin/staging_access.txt"
        content = body.content or "Staging DB host: finance-db-02 (10.24.8.15)\nUser: svc_payroll\nNote: check /opt/backups/.env.bak\n"
    else:
        path = body.path or "/home/admin/payroll_audit_note.txt"
        canary = await database.get_or_create_canary(
            app.state.pool,
            session_id=sid,
            kind="URL",
            placement=path,
            filename=os.path.basename(path) or "audit_note.txt",
        )
        content = body.content or f"Q4 Audit verification URL:\nhttp://127.0.0.1:8080/s/{canary['id']}\n"

    canon = await app.state.dm.drop_breadcrumb(akey, path, content)
    await pipeline.record_and_broadcast(
        app.state.pool,
        app.state.hub,
        session,
        event_type="DEFENDER_ACTION",
        input_payload=f"Dropped {body.kind} breadcrumb at {canon}",
        response_text="Planted in attacker virtual filesystem",
        source="STATIC",
        started_monotonic=time.monotonic(),
        latency_ms=0,
        mitre_id="T0000",
        mitre_name="Defender Response",
    )
    return {"ok": True, "path": canon, "canary": canary}


@app.post("/api/sessions/{session_id}/end", dependencies=[Depends(require_defender)])
async def api_end_session(session_id: str, body: EndSessionRequest | None = None) -> dict[str, Any]:
    sid = _parse_uuid(session_id)
    do_block = bool(body and body.block)
    session = await database.end_session(app.state.pool, sid, "DEFENDER", block=do_block)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")

    events = await database.list_session_events_ordered(app.state.pool, sid, limit=200)
    milestones = await database.list_session_milestones(app.state.pool, sid)
    can_rows = await database.list_canaries(app.state.pool, session_id=sid)
    rule_rows = await database.list_rules(app.state.pool, session_id=sid)
    verdict = profiler.compute_verdict(events, milestones, can_rows, rule_rows)
    await database.update_session_verdict(app.state.pool, sid, verdict)
    session["verdict"] = verdict

    await pipeline.record_and_broadcast(
        app.state.pool,
        app.state.hub,
        session,
        event_type="DEFENDER_ACTION",
        input_payload=f"Ended session {sid[:8]} (reason=DEFENDER, block={do_block})",
        response_text=f"Verdict: {verdict}",
        source="STATIC",
        started_monotonic=time.monotonic(),
        latency_ms=0,
        mitre_id="T0000",
        mitre_name="Defender Response",
    )
    await app.state.hub.broadcast("session_updated", sid, session)
    return {"ok": True, "session": session, "verdict": verdict}


@app.websocket("/ws/dashboard")
async def ws_dashboard(websocket: WebSocket) -> None:
    # Checked BEFORE accept(): a rejected handshake never opens, so nothing can be read.
    if not defender_request_ok(websocket.headers) or not defender_authenticated(
        websocket.headers, websocket.cookies
    ):
        await websocket.close(code=1008)
        return
    await app.state.hub.connect(websocket)
    try:
        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                break
    except Exception:
        pass
    finally:
        await app.state.hub.disconnect(websocket)


app.include_router(DEFENDER_ROUTER)
app.include_router(demo_routes.build_router(require_defender))
app.include_router(defense_routes.build_router(require_defender))
app.include_router(reality_routes.build_router(require_defender))
app.include_router(learn_routes.build_router(require_defender))
app.include_router(fincore_routes.build_router(require_defender))
app.include_router(
    decoy_routes.build_router(
        decoy_routes.DecoyContext(
            settings=settings,
            resolve_session=_resolve_or_create_portal_session,
            set_cookie=lambda res, sid, req: _set_decoy_cookie(res, sid, authenticated=False, secure=cookie_secure(req)),
            post_intel=_post_event_intelligence,
        )
    )
)
