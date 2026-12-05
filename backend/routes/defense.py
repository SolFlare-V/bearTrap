"""Defence endpoints for the dashboard: auto-apply status and pause switch, and the defence activity feed.

Every route needs the defender session (passed in, so this module never imports main).
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

import database
from middleware import defense_bundle


class AutoApplyRequest(BaseModel):
    enabled: bool


def build_router(require_defender: Callable[..., None]) -> APIRouter:
    router = APIRouter(prefix="/api/defense", dependencies=[Depends(require_defender)])

    @router.get("/status")
    async def status(request: Request) -> dict[str, Any]:
        return await request.app.state.autovax.status()

    @router.post("/auto-apply")
    async def set_auto_apply(body: AutoApplyRequest, request: Request) -> dict[str, Any]:
        await request.app.state.autovax.set_enabled(body.enabled)
        return await request.app.state.autovax.status()

    @router.get("/activity")
    async def activity(request: Request, limit: int = 60) -> dict[str, Any]:
        """Newest-first audit entries plus the rules the engine applied or is holding, each with its expiry."""
        pool = request.app.state.pool
        rules = [r for r in await database.list_rules(pool, limit=200) if r.get("auto") or r.get("hold_reason")]
        return {"status": await request.app.state.autovax.status(), "audit": await database.list_audit(pool, limit), "rules": rules}

    @router.get("/bundle")
    async def bundle(request: Request) -> dict[str, Any]:
        """Rules, detections, watchlist and checklist a real server can use. Text only; nothing is deployed from here."""
        pool = request.app.state.pool
        rules = await database.list_rules(pool, limit=300)
        burned = await database.list_burned_credentials(pool)
        return defense_bundle.build(rules, burned)

    return router
