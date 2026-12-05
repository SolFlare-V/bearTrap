"""Decoy web surface: realistic 404s and tempting files that scanners and humans look for.

nginx serves the portal's own pages and assets. Every other path on the attacker-facing port reaches ``/__probe`` here
with the original URI in a header. A path in DECOYS gets a believable response (all in the FinCore story: same host,
database, staff and versions as the fake server); anything else gets a real nginx-style 404. Every hit is logged as an
event with a MITRE tag, run through detection like any other input, and bait files carry a canary beacon.

Nothing here executes attacker input, and no response contains anything real.
"""
from __future__ import annotations

import io
import re
import time
import zipfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from fastapi import APIRouter, Request, Response

import database
import pipeline
from middleware import canaries

MAX_URI = 300
MAX_BODY = 4096
# Requests every browser makes by itself: not attacker activity, never logged.
IGNORED = frozenset({"/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/manifest.json", "/sw.js"})

NGINX_404 = (
    b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
    b"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)

_SECRET = canaries.PLANTED_CREDENTIALS[0]["secret"]  # the .env.bak database password: using it anywhere raises the alarm

TECH_MITRE = ("T1595.003", "Active Scanning: Wordlist Scanning")
CRED_FILE_MITRE = ("T1552.001", "Unsecured Credentials: Credentials In Files")
DATA_MITRE = ("T1005", "Data from Local System")
LOGIN_MITRE = ("T1110", "Brute Force")
DISCOVERY_MITRE = ("T1083", "File and Directory Discovery")


@dataclass(frozen=True)
class Reply:
    body: bytes
    media_type: str
    status: int = 200
    headers: dict[str, str] | None = None


@dataclass(frozen=True)
class Decoy:
    name: str
    mitre: tuple[str, str]
    bait: bool                       # carries a beacon / credential and raises a defender alert when requested
    render: Callable[[str], Reply]   # beacon link -> response
    login_fields: tuple[str, str] | None = None  # POST form fields (user, password) logged as a login attempt


def _env(link: str) -> Reply:
    body = (
        "APP_ENV=production\nAPP_NAME=ledger-api\nAPP_DEBUG=false\nDB_HOST=10.24.8.14\nDB_PORT=5432\nDB_NAME=fincore_prod\n"
        f"DB_USER=svc_payroll\nDB_PASS={_SECRET}\nREDIS_URL=redis://127.0.0.1:6379/2\n"
        "SMTP_HOST=mail-relay.corp.fincore.internal\nSMTP_FROM=ledger-alerts@fincore.internal\n"
        f"AUDIT_CALLBACK_URL={link}\n"
    )
    return Reply(body.encode(), "text/plain; charset=utf-8")


def _git_config(link: str) -> Reply:
    body = (
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"
        '[remote "origin"]\n\turl = https://git.corp.fincore.internal/platform/ledger-api.git\n'
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n'
        f"[audit]\n\tendpoint = {link}\n"
    )
    return Reply(body.encode(), "text/plain; charset=utf-8")


def _robots(_link: str) -> Reply:
    body = "User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nDisallow: /swagger.json\nDisallow: /phpmyadmin/\nDisallow: /server-status\n"
    return Reply(body.encode(), "text/plain; charset=utf-8")


def _server_status(_link: str) -> Reply:
    t = int(time.time() // 60)
    accepts = 1_843_921 + t % 5000
    body = f"Active connections: {5 + t % 7} \nserver accepts handled requests\n {accepts} {accepts} {accepts * 3 + 11} \nReading: 0 Writing: {1 + t % 3} Waiting: {4 + t % 4} \n"
    return Reply(body.encode(), "text/plain; charset=utf-8")


def _swagger(link: str) -> Reply:
    import json

    doc = {
        "openapi": "3.0.3",
        "info": {"title": "FinCore Ledger API", "version": "2.14.1", "contact": {"name": "Platform Ops", "email": "raj.menon@fincore.internal"}},
        "servers": [{"url": "https://ledger.corp.fincore.internal"}],
        "x-audit-callback": link,
        "paths": {
            "/api/v1/auth/login": {"post": {"summary": "Sign in to the operations console", "responses": {"200": {"description": "OK"}}}},
            "/api/v1/console/overview": {"get": {"summary": "Host and service overview", "responses": {"200": {"description": "OK"}}}},
            "/api/v1/files/{filename}": {"get": {"summary": "Download a backup artefact", "parameters": [{"name": "filename", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "OK"}}}},
        },
    }
    return Reply(json.dumps(doc, indent=2).encode(), "application/json")


def _wp_login(_link: str) -> Reply:
    page = (
        '<!DOCTYPE html><html lang="en-US"><head><meta charset="utf-8"><title>Log In &lsaquo; FinCore Investor Relations &#8212; WordPress</title>'
        '<meta name="robots" content="noindex,noarchive"></head><body class="login"><div id="login"><h1><a href="https://ir.fincore.com/">FinCore Investor Relations</a></h1>'
        '<form name="loginform" id="loginform" action="/wp-login.php" method="post"><p><label for="user_login">Username or Email Address</label>'
        '<input type="text" name="log" id="user_login" size="20" autocapitalize="off"></p><p><label for="user_pass">Password</label>'
        '<input type="password" name="pwd" id="user_pass" size="20"></p><p class="submit"><input type="submit" name="wp-submit" id="wp-submit" value="Log In"></p></form></div></body></html>'
    )
    return Reply(page.encode(), "text/html; charset=UTF-8")


def _wp_login_failed(_link: str) -> Reply:
    page = _wp_login("").body.decode().replace(
        '<form name="loginform"', '<div id="login_error"><strong>Error:</strong> The username or password you entered is incorrect.</div><form name="loginform"'
    )
    return Reply(page.encode(), "text/html; charset=UTF-8")


def _phpmyadmin(_link: str) -> Reply:
    page = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>phpMyAdmin</title></head><body><h1>Welcome to phpMyAdmin</h1>'
        '<form method="post" action="/phpmyadmin/index.php" name="login_form"><label for="input_username">Username:</label>'
        '<input type="text" name="pma_username" id="input_username"><label for="input_password">Password:</label>'
        '<input type="password" name="pma_password" id="input_password"><input type="submit" value="Go"></form></body></html>'
    )
    return Reply(page.encode(), "text/html; charset=utf-8")


def _backup_zip(link: str) -> Reply:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", "FinCore ledger nightly export (3 files). Handled by platform-ops, do not forward.\n")
        zf.writestr(".env", _env(link).body.decode())
        zf.writestr("payroll_export_2026Q3.csv", "emp_id,name,department,gross\n1042,Priya Raman,Treasury,6850.00\n1043,Marcus Webb,Audit,7120.50\n1051,Elena Rossi,Compliance,6410.00\n")
    return Reply(buf.getvalue(), "application/zip", headers={"Content-Disposition": 'attachment; filename="backup.zip"'})


DECOYS: dict[str, Decoy] = {
    "/.env": Decoy(".env", CRED_FILE_MITRE, True, _env),
    "/.git/config": Decoy(".git/config", CRED_FILE_MITRE, True, _git_config),
    "/backup.zip": Decoy("backup.zip", DATA_MITRE, True, _backup_zip),
    "/swagger.json": Decoy("swagger.json", DISCOVERY_MITRE, True, _swagger),
    "/robots.txt": Decoy("robots.txt", DISCOVERY_MITRE, False, _robots),
    "/server-status": Decoy("server-status", DISCOVERY_MITRE, False, _server_status),
    "/wp-login.php": Decoy("wp-login.php", TECH_MITRE, False, _wp_login, ("log", "pwd")),
    "/phpmyadmin": Decoy("phpmyadmin", TECH_MITRE, False, _phpmyadmin, ("pma_username", "pma_password")),
}
DECOYS["/phpmyadmin/"] = DECOYS["/phpmyadmin"]
DECOYS["/phpmyadmin/index.php"] = DECOYS["/phpmyadmin"]
_CLEAN = re.compile(r"[^\x20-\x7e]")


def _clean(text: str, limit: int) -> str:
    return _CLEAN.sub("?", text)[:limit]


@dataclass
class DecoyContext:
    """What the router needs from the engine (passed in so this module never imports main)."""

    settings: Any
    resolve_session: Callable[[Request, str], Awaitable[tuple[dict[str, Any], bool]]]
    set_cookie: Callable[[Response, str, Request], None]
    post_intel: Callable[..., Awaitable[None]]


def build_router(ctx: DecoyContext) -> APIRouter:
    router = APIRouter()

    @router.api_route("/__probe", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    async def probe(request: Request) -> Response:
        t0 = time.monotonic()
        method = _clean(request.headers.get("x-original-method", request.method), 10).upper() or "GET"
        original = _clean(request.headers.get("x-original-uri", "/"), MAX_URI) or "/"
        parts = urlsplit(original)
        path = parts.path or "/"
        if path in IGNORED:
            return Response(NGINX_404, status_code=404, media_type="text/html")

        app = request.app
        ip = pipeline.extract_client_ip(request.headers, request.client.host if request.client else None, demo_mode=ctx.settings.demo_mode)
        if await database.is_ip_blocked(app.state.pool, ip):
            return Response(b'{"detail":"Access denied"}', status_code=403, media_type="application/json")

        decoy = DECOYS.get(path.lower())
        session, created = await ctx.resolve_session(request, ip)
        if created:
            await app.state.hub.broadcast("session_created", session["id"], session)

        reply = Reply(NGINX_404, "text/html", 404)
        mitre = TECH_MITRE
        event_type, label = "HTTP_PROBE", f"{method} {original}"
        if decoy is not None:
            mitre = decoy.mitre
            link = ""
            canary: dict[str, Any] | None = None
            if decoy.bait or decoy.login_fields:
                canary = await database.get_or_create_canary(
                    app.state.pool, session_id=session["id"], kind="URL", placement=f"http:{path.lower()}", filename=decoy.name
                )
                host = request.headers.get("host", "")
                safe = host if host and all(c.isalnum() or c in ".-:" for c in host) else ""
                _gif, link = canaries._beacon_urls(f"{request.url.scheme}://{safe}" if safe else "", canary["id"])
            reply = decoy.render(link)
            if method == "POST" and decoy.login_fields:
                form = parse_qs((await request.body())[:MAX_BODY].decode("utf-8", "ignore"))
                user = _clean((form.get(decoy.login_fields[0]) or [""])[0], 64)
                pwd = _clean((form.get(decoy.login_fields[1]) or [""])[0], 64)
                event_type, label = "LOGIN_ATTEMPT", f"{decoy.name} user={user} pass={pwd}"
                mitre = LOGIN_MITRE
                reply = _wp_login_failed("") if "wp-login" in path.lower() else reply
            if decoy.bait and canary is not None:
                await app.state.hub.broadcast(
                    "canary_alert", session["id"],
                    {"severity": "HIGH", "canary": canary, "ip": ip, "user_agent": request.headers.get("user-agent", ""),
                     "message": f"Decoy file requested: {path} (carries a tracking beacon and a credential canary)"},
                )

        await pipeline.record_and_broadcast(
            app.state.pool, app.state.hub, session,
            event_type=event_type, input_payload=label,
            response_text=f"{reply.status} {'OK' if reply.status == 200 else 'Not Found'}"
            + (f" - decoy {decoy.name}" if decoy is not None else ""),
            source="STATIC", started_monotonic=t0, mitre_id=mitre[0], mitre_name=mitre[1],
        )
        await ctx.post_intel(session, event_type=event_type, input_payload=label)

        out = Response(reply.body, status_code=reply.status, media_type=reply.media_type, headers=reply.headers or {})
        out.headers["Cache-Control"] = "no-store"
        if created:  # never rewrite an existing cookie: it may carry a signed-in terminal session
            ctx.set_cookie(out, session["id"], request)
        return out

    return router
