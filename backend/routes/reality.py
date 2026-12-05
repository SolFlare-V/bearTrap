"""GET /api/reality: the defender-only self-fingerprint test of our own simulated server (cached for 60 s)."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Request

from middleware import reality


def build_router(require_defender: Callable[..., None]) -> APIRouter:
    router = APIRouter(prefix="/api", dependencies=[Depends(require_defender)])

    @router.get("/reality")
    async def get_reality(request: Request) -> dict[str, Any]:
        dm = request.app.state.dm
        return await reality.report(dm.seed, dm.ghost)

    return router
