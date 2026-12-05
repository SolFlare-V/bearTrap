"""Approved real-server vaccination rules, handed to the Fincore gateway.

Same safety model as the honeynet gateway: this process only writes a candidate file to a shared volume. The
fincore-reloader sidecar re-checks every line against the rule grammar, runs `nginx -t` and reloads, then writes a
result. Only rules a person approved (target 'real', status APPLIED) are ever sent, and every line must also pass
the vaccinator's own validator here, so attacker text cannot reach the gateway.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from typing import Any

from middleware.vaccinator import validate_nginx_rule


def render(req_id: str, rules: list[dict[str, Any]]) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", req_id):
        raise ValueError("Invalid request id")
    lines = [f"# id: {req_id}", "# approved real-server vaccination rules"]
    seen: set[str] = set()
    for rule in rules:
        for ln in str(rule.get("nginx_rule") or "").splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#") or ln in seen:
                continue
            if not validate_nginx_rule(ln):
                raise ValueError(f"Refusing unsafe rule line: {ln!r}")
            # `deny <ip>;` lines are for the honeynet gateway only; the real-server channel takes request rules.
            if ln.startswith("deny "):
                continue
            seen.add(ln)
            lines.append(ln)
    return "\n".join(lines) + "\n"


class FincoreRules:
    def __init__(self, exchange_dir: str) -> None:
        self.dir = exchange_dir
        self._lock = asyncio.Lock()

    async def apply(self, rules: list[dict[str, Any]], *, timeout_s: float = 8.0) -> tuple[bool, str]:
        """Publish the complete approved-rule set and wait for the sidecar's answer."""
        req_id = str(uuid.uuid4())
        try:
            content = render(req_id, rules)
        except ValueError as exc:
            return False, str(exc)
        tmp = os.path.join(self.dir, "fincore_rules.conf.tmp")
        new = os.path.join(self.dir, "fincore_rules.conf.new")
        result = os.path.join(self.dir, "fincore_rules_result.json")
        async with self._lock:
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(content)
                os.replace(tmp, new)
            except OSError as exc:
                return False, f"could not reach the real-server gateway: {exc}"
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                await asyncio.sleep(0.2)
                try:
                    with open(result, "r", encoding="utf-8") as f:
                        data = json.load(f)
                except (OSError, ValueError):
                    continue
                if data.get("id") == req_id:
                    ok = data.get("status") == "applied"
                    return ok, str(data.get("message") or ("applied" if ok else "failed"))
            return False, "Timed out waiting for the fincore-reloader sidecar"
