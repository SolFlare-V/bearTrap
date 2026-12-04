"""Guided-demo endpoints (defender dashboard "Start demo").

Runs one of three fixed scripted attackers against this engine's own trap routes (see middleware/demo_runner.py).
Every route needs the defender session; the caller picks a persona name, never a command.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from middleware.demo_runner import PERSONAS, persona_catalog


class DemoRunRequest(BaseModel):
    persona: str = Field(..., min_length=1, max_length=20)


def build_router(require_defender: Callable[..., None]) -> APIRouter:
    """Router with the defender check applied to every route (passed in, so this module never imports main)."""
    router = APIRouter(prefix="/api/demo", dependencies=[Depends(require_defender)])

    @router.get("/personas")
    async def personas(request: Request) -> dict[str, Any]:
        return {"personas": persona_catalog(), "status": request.app.state.demo.state.public()}

    @router.get("/status")
    async def status(request: Request) -> dict[str, Any]:
        return request.app.state.demo.state.public()

    @router.post("/run")
    async def run(body: DemoRunRequest, request: Request) -> JSONResponse:
        demo = request.app.state.demo
        if body.persona not in PERSONAS:
            raise HTTPException(status_code=400, detail="Unknown persona")
        if not demo.start(body.persona):
            return JSONResponse({"ok": False, "detail": "A demo is already running", **demo.state.public()}, status_code=409)
        return JSONResponse({"ok": True, **demo.state.public()})

    @router.post("/stop")
    async def stop(request: Request) -> dict[str, Any]:
        await request.app.state.demo.stop()
        return {"ok": True, **request.app.state.demo.state.public()}

    return router
