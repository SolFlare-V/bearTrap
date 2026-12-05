"""Defender (dashboard) authentication: request guards, login lockout and the /api/auth routes."""
from __future__ import annotations

import asyncio
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

import pipeline
from config import load_settings

settings = load_settings()
DEFENDER_ROUTER = APIRouter()


class TokenLogin(BaseModel):
    token: str = Field(..., min_length=1, max_length=256)


def cookie_secure(request: Request) -> bool:
    """Secure flag for cookies: forced by COOKIE_SECURE, or automatic when the request came in over HTTPS."""
    if settings.cookie_secure:
        return True
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"


# ---------------------------------------------------------------------------
# Defender authentication (dashboard). Applies to every defender route below.
# ---------------------------------------------------------------------------


def defender_request_ok(headers: Any) -> bool:
    """Host (DNS-rebinding guard) and Origin (cross-site guard) checks shared by HTTP and WebSocket routes."""
    return pipeline.host_allowed(headers.get("host"), settings.dash_allowed_hosts) and pipeline.origin_allowed(
        headers.get("origin"), settings.dash_allowed_hosts
    )


def defender_authenticated(headers: Any, cookies: Any) -> bool:
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer ") and pipeline.token_matches(auth[7:].strip(), settings.dash_token):
        return True
    return pipeline.verify_dash_cookie(cookies.get(pipeline.DASH_COOKIE_NAME), settings.cookie_secret)


def require_defender(request: Request) -> None:
    if not defender_request_ok(request.headers):
        raise HTTPException(status_code=403, detail="Forbidden")
    if not defender_authenticated(request.headers, request.cookies):
        raise HTTPException(status_code=401, detail="Not authenticated")


_LOGIN_MAX_FAILS = 5
_LOGIN_WINDOW_S = 300.0
_login_failures: dict[str, list[float]] = {}


def _login_locked(key: str, now: float) -> bool:
    """True when this client has failed the dashboard login too often in the last few minutes."""
    recent = [t for t in _login_failures.get(key, []) if now - t < _LOGIN_WINDOW_S]
    if recent:
        _login_failures[key] = recent
    else:
        _login_failures.pop(key, None)
    return len(recent) >= _LOGIN_MAX_FAILS


@DEFENDER_ROUTER.post("/api/auth/login")
async def auth_login(body: TokenLogin, request: Request) -> Response:
    if not defender_request_ok(request.headers):
        raise HTTPException(status_code=403, detail="Forbidden")
    key = request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")  # nginx sets x-real-ip
    now = time.monotonic()
    if _login_locked(key, now):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again in a few minutes.")
    if not pipeline.token_matches(body.token, settings.dash_token):
        _login_failures.setdefault(key, []).append(now)
        await asyncio.sleep(0.5)  # slows online guessing; nginx also rate-limits this route
        raise HTTPException(status_code=401, detail="Not authenticated")
    _login_failures.pop(key, None)
    res = Response(status_code=204)
    res.set_cookie(
        key=pipeline.DASH_COOKIE_NAME,
        value=pipeline.sign_dash_cookie(settings.cookie_secret, settings.dash_cookie_ttl_s),
        max_age=settings.dash_cookie_ttl_s,
        httponly=True,
        samesite="strict",
        secure=cookie_secure(request),
        path="/",
    )
    return res


@DEFENDER_ROUTER.post("/api/auth/logout")
async def auth_logout(request: Request) -> Response:
    if not defender_request_ok(request.headers):
        raise HTTPException(status_code=403, detail="Forbidden")
    res = Response(status_code=204)
    res.delete_cookie(key=pipeline.DASH_COOKIE_NAME, path="/")
    return res


@DEFENDER_ROUTER.get("/api/auth/me", dependencies=[Depends(require_defender)])
async def auth_me() -> dict[str, bool]:
    return {"ok": True}
