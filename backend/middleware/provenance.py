"""Provenance chain for one session: entry route -> credential -> pivot -> target, from records only (nothing guessed)."""
from __future__ import annotations

import re
from typing import Any

from . import honeynet

_PIVOT = re.compile(r"^\s*(ssh|scp|sftp|psql|mysql|su|sudo\s+su|sudo\s+-i|nc|telnet)\b", re.IGNORECASE)
_PIVOT_MS = ("PRIV_ESC", "LATERAL", "PERSISTENCE")
_NODE_PREFIX = re.compile(r"^\[[\w.-]+\]\s*")       # optional "[node] " tag a caller may put in front of an event's input
_SSH_CMD = re.compile(r"^\s*(?:sshpass\b.*?\s)?(ssh|scp|sftp)\b", re.IGNORECASE)
_FAILED = re.compile(r"Permission denied|Could not resolve|No route to host|timed out|Connection refused|Network is unreachable|usage:|Connection closed|Connection reset", re.IGNORECASE)
_ENTRY_TYPES = {"LOGIN": "login form", "SSH_LOGIN": "SSH login", "HTTP": "web request", "AI_AGENT": "AI-agent probing"}


def _event_input(ev: dict[str, Any]) -> str:
    return _NODE_PREFIX.sub("", str(ev.get("input") or ""))


def _ssh_target(text: str) -> honeynet.HoneyNode | None:
    """Honeynet node named by an ssh/scp/sftp command line (user@host, host, or host:path); None otherwise."""
    for tok in text.split()[1:]:
        if tok.startswith("-"):
            continue
        host = tok.rpartition("@")[2].split(":", 1)[0]
        node = honeynet.resolve(host)
        if node is not None:
            return node
    return None


def hops_from_events(events: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Replay a session's shell events (oldest first) into honeynet hops: [{from, to, via}].

    A hop is an ssh/scp/sftp whose recorded answer is a login (banner with `Last login:`) or a clean remote command;
    `exit`/`logout` answered with `Connection to ... closed.` goes back one host. Nothing is guessed: no answer, no hop."""
    stack = [honeynet.ENTRY_ID]
    hops: list[dict[str, str]] = []
    waiting: honeynet.HoneyNode | None = None      # ssh asked for a password; the next line may be the password
    for ev in events:
        if ev.get("type") != "SHELL_CMD":
            continue
        text = _event_input(ev)
        resp = str(ev.get("response") or "")
        if re.fullmatch(r"\s*(exit|logout)\s*", text) and re.search(r"Connection to \S+ closed\.", resp):
            if len(stack) > 1:
                stack.pop()
            waiting = None
            continue
        m = _SSH_CMD.match(text)
        if m:
            target = _ssh_target(text)
            waiting = None
            if target is None or target.entry:
                continue
            if resp.rstrip().endswith("password:"):
                waiting = target
            elif "Last login:" in resp:
                hops.append({"from": stack[-1], "to": target.id, "via": m.group(1).lower()})
                stack.append(target.id)
            elif resp.strip() and not _FAILED.search(resp) and m.group(1).lower() == "ssh":
                hops.append({"from": stack[-1], "to": target.id, "via": "ssh (single command)"})
            elif m.group(1).lower() == "scp" and re.search(r"100%", resp):
                hops.append({"from": stack[-1], "to": target.id, "via": "scp"})
            continue
        if waiting is not None:
            if "Last login:" in resp:
                hops.append({"from": stack[-1], "to": waiting.id, "via": "ssh (password)"})
                stack.append(hops[-1]["to"])
                waiting = None
            elif "password:" not in resp:
                waiting = None
    return hops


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
    hops = hops_from_events(events)
    seen_nodes = {h["to"] for h in hops}
    for i, h in enumerate(hops, 1):
        chain.append({"step": "hop", "label": f"Hop {i}: {h['from']} -> {h['to']} (emulated)",
                      "detail": f"{h['via']} to {h['to']} {honeynet.get(h['to']).ip}, an emulated host", "node": h["to"], "from": h["from"]})
    for m in milestones:       # a reached node with no replayable event (answers not stored): still one hop, from the entry host
        if ms_kind(m).upper() != "HOST_REACHED":
            continue
        d = ms_detail(m)
        node = honeynet.get(d) or (honeynet.resolve(d.split(":", 1)[1]) if d.startswith("db:") else None)
        if node is not None and not node.entry and node.id not in seen_nodes:
            seen_nodes.add(node.id)
            chain.append({"step": "hop", "label": f"Hop: {honeynet.ENTRY_ID} -> {node.id} (emulated)",
                          "detail": f"HOST_REACHED {d}", "node": node.id, "from": honeynet.ENTRY_ID})
    pivot_ms = next((m for m in milestones if ms_kind(m).upper() in _PIVOT_MS), None)
    pivot_ev = next((e for e in events if e.get("type") == "SHELL_CMD" and _PIVOT.match(_event_input(e))), None)
    if pivot_ms is not None:
        chain.append({"step": "pivot", "label": "Pivot / privilege change", "detail": f"{ms_kind(pivot_ms)} {ms_detail(pivot_ms)}".strip()[:120]})
    elif pivot_ev is not None:
        chain.append({"step": "pivot", "label": "Pivot command", "detail": str(pivot_ev.get("input"))[:120]})
    target = next((m for m in milestones if ms_kind(m).upper() in ("DATA_ACCESS", "EXFIL")), None)
    if target is not None:
        chain.append({"step": "target", "label": "Target reached", "detail": f"{ms_kind(target)} {ms_detail(target)}".strip()[:120]})
    else:
        db = next((e for e in reversed(events) if e.get("type") == "SHELL_CMD" and re.match(r"\s*(psql|mysql)\b", _event_input(e))), None)
        if db is not None:
            chain.append({"step": "target", "label": "Database reached", "detail": str(db.get("input"))[:120]})
    return chain
