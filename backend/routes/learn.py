"""Defender-only learning endpoints: honeytoken decode. Every route needs the defender session (passed in)."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from middleware import sqldata


class DecodeRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=200)


def build_router(require_defender: Callable[..., None]) -> APIRouter:
    router = APIRouter(prefix="/api/honeytoken", dependencies=[Depends(require_defender)])

    @router.post("/decode")
    async def decode(body: DecodeRequest, request: Request) -> dict[str, Any]:
        """Which session was this planted account number issued to? Checks the keyed tag against known sessions."""
        rows = await request.app.state.pool.fetch(
            "SELECT id::text AS id, ip, started_at FROM sessions ORDER BY started_at DESC LIMIT 20000"
        )
        found = sqldata.decode_honeytoken(body.value, [r["id"] for r in rows])
        if found is None:
            return {"found": False, "session_id": None, "ip": None, "first_seen": None}
        row = next(r for r in rows if r["id"] == found)
        return {"found": True, "session_id": found, "ip": row["ip"], "first_seen": row["started_at"].isoformat()}

    return router
