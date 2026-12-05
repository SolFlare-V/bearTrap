"""Dashboard endpoints for the Fincore gateway's hostile-address list.

Every route needs the defender session (passed in, so this module never imports main). Adding an address needs a
high-confidence source and a public address; approving it (which is what actually routes the visitor to the
honeynet) is a separate, explicit defender action unless FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE is on.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from middleware.fincore_router import FincoreRouter


class HostileAdd(BaseModel):
    ip: str = Field(..., min_length=3, max_length=45)
    source: str = Field(..., min_length=1, max_length=32)
    detail: str = Field("", max_length=200)


def build_router(require_defender: Callable[..., None]) -> APIRouter:
    router = APIRouter(prefix="/api/fincore", dependencies=[Depends(require_defender)])

    def engine(request: Request) -> FincoreRouter:
        return request.app.state.fincore

    @router.get("/hostile")
    async def list_hostile(request: Request) -> dict[str, Any]:
        return await engine(request).status()

    @router.post("/hostile")
    async def add_hostile(body: HostileAdd, request: Request) -> dict[str, Any]:
        try:
            entry = await engine(request).add(body.ip, body.source, body.detail)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"entry": entry, "status": await engine(request).status()}

    @router.post("/hostile/{ip}/approve")
    async def approve_hostile(ip: str, request: Request) -> dict[str, Any]:
        try:
            entry = await engine(request).approve(ip, by="defender")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if entry is None:
            raise HTTPException(status_code=404, detail="No such entry (it may have expired)")
        return {"entry": entry, "status": await engine(request).status()}

    @router.delete("/hostile/{ip}")
    async def remove_hostile(ip: str, request: Request) -> dict[str, Any]:
        try:
            gone = await engine(request).remove(ip)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not gone:
            raise HTTPException(status_code=404, detail="No such entry")
        return {"removed": True, "status": await engine(request).status()}

    return router
