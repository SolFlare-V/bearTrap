"""Defence endpoints for the dashboard: auto-apply status and pause switch, and the defence activity feed.

Every route needs the defender session (passed in, so this module never imports main).
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

import database
from middleware import defense_bundle


class AutoApplyRequest(BaseModel):
    enabled: bool


def build_router(require_defender: Callable[..., None]) -> APIRouter:
    router = APIRouter(prefix="/api/defense", dependencies=[Depends(require_defender)])

    @router.get("/status")
    async def status(request: Request) -> dict[str, Any]:
        out = await request.app.state.autovax.status()
        pending = await database.list_rules(request.app.state.pool, status="PENDING", limit=200)
        out["pending_real"] = sum(1 for r in pending if r.get("target") == "real")
        return out

    @router.post("/auto-apply")
    async def set_auto_apply(body: AutoApplyRequest, request: Request) -> dict[str, Any]:
        await request.app.state.autovax.set_enabled(body.enabled)
        return await request.app.state.autovax.status()

    @router.get("/activity")
    async def activity(request: Request, limit: int = 60) -> dict[str, Any]:
        """Newest-first audit entries plus the rules the engine applied or is holding (and every real-server rule), each with its target and expiry."""
        pool = request.app.state.pool
        rules = [r for r in await database.list_rules(pool, limit=200) if r.get("auto") or r.get("hold_reason") or r.get("target") == "real"]
        return {"status": await request.app.state.autovax.status(), "audit": await database.list_audit(pool, limit), "rules": rules}

    @router.get("/bundle")
    async def bundle(request: Request) -> dict[str, Any]:
        """Rules, detections, watchlist and checklist a real server can use. Text only; nothing is deployed from here."""
        pool = request.app.state.pool
        rules = await database.list_rules(pool, limit=300)
        burned = await database.list_burned_credentials(pool)
        return defense_bundle.build(rules, burned)

    @router.get("/export/stix")
    async def export_stix(request: Request) -> Response:
        """STIX 2.1 bundle: indicators for applied rules and block-candidate addresses."""
        pool = request.app.state.pool
        text = defense_bundle.stix_text(await database.list_rules(pool, limit=300), await database.list_burned_credentials(pool))
        return Response(text, media_type="application/json")

    @router.get("/export/csv")
    async def export_csv(request: Request) -> PlainTextResponse:
        return PlainTextResponse(defense_bundle.csv_text(await database.list_rules(request.app.state.pool, limit=300)))

    @router.get("/export/ratelimit")
    async def export_ratelimit() -> PlainTextResponse:
        """Nginx login rate-limit snippet for a person to review."""
        return PlainTextResponse(defense_bundle.rate_limit_text())

    return router
