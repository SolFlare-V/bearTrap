"""Provenance chain for one session: entry route -> credential -> pivot -> target, from records only (nothing guessed)."""
from __future__ import annotations

import re
from typing import Any

_PIVOT = re.compile(r"^\s*(ssh|scp|sftp|psql|mysql|su|sudo\s+su|sudo\s+-i|nc|telnet)\b", re.IGNORECASE)
_PIVOT_MS = ("PRIV_ESC", "LATERAL", "PERSISTENCE")
_ENTRY_TYPES = {"LOGIN": "login form", "SSH_LOGIN": "SSH login", "HTTP": "web request", "AI_AGENT": "AI-agent probing"}


def build_chain(events: list[dict[str, Any]], canaries: list[dict[str, Any]], milestones: list[Any]) -> list[dict[str, str]]:
    """Ordered steps {step, label, detail}; a step is left out when no record supports it.

    `milestones` may be dicts (kind, detail) or plain kind strings.
    """
    chain: list[dict[str, str]] = []
    first = events[0] if events else None
    if first is not None:
        kind = _ENTRY_TYPES.get(str(first.get("type")), str(first.get("type") or "event"))
        chain.append({"step": "entry", "label": "Entry route", "detail": f"{kind}: {str(first.get('input') or '')[:80]}".rstrip(": ")})

    def ms_kind(m: Any) -> str:
        return str(m.get("kind") if isinstance(m, dict) else m)

    def ms_detail(m: Any) -> str:
        return str(m.get("detail") or "") if isinstance(m, dict) else ""

    cred = next((m for m in milestones if "CRED" in ms_kind(m).upper()), None)
    if cred is not None:
        chain.append({"step": "credential", "label": "Credential obtained", "detail": f"{ms_kind(cred)} {ms_detail(cred)}".strip()[:120]})
    else:
        planted = next((c for c in canaries if c.get("triggered")), None)
        if planted is not None:
            chain.append({"step": "credential", "label": "Planted credential used",
                          "detail": f"{planted.get('kind') or 'canary'} {planted.get('filename') or planted.get('placement') or ''}".strip()[:120]})
    pivot_ms = next((m for m in milestones if ms_kind(m).upper() in _PIVOT_MS), None)
    pivot_ev = next((e for e in events if e.get("type") == "SHELL_CMD" and _PIVOT.match(str(e.get("input") or ""))), None)
    if pivot_ms is not None:
        chain.append({"step": "pivot", "label": "Pivot / privilege change", "detail": f"{ms_kind(pivot_ms)} {ms_detail(pivot_ms)}".strip()[:120]})
    elif pivot_ev is not None:
        chain.append({"step": "pivot", "label": "Pivot command", "detail": str(pivot_ev.get("input"))[:120]})
    target = next((m for m in milestones if ms_kind(m).upper() in ("DATA_ACCESS", "EXFIL")), None)
    if target is not None:
        chain.append({"step": "target", "label": "Target reached", "detail": f"{ms_kind(target)} {ms_detail(target)}".strip()[:120]})
    else:
        db = next((e for e in reversed(events) if e.get("type") == "SHELL_CMD" and re.match(r"\s*(psql|mysql)\b", str(e.get("input") or ""))), None)
        if db is not None:
            chain.append({"step": "target", "label": "Database reached", "detail": str(db.get("input"))[:120]})
    return chain
