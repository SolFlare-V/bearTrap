"""Auto-vaccination: attack rules apply to the gateway by themselves, inside guardrails.

When the detector sees a known attack pattern it drafts an Nginx rule. This module decides, without a click, whether the
rule may go live:

* the rule already passed the Nginx safety grammar (vaccinator.py): fixed line shapes, no attacker text, no private IPs;
* a benign-traffic test: a rule that would also match normal requests is not applied, it is held for a person;
* a rule aimed at a real server (target 'real') is never applied by the engine: it is always held for a person;
* an hourly cap, so a flood of attacks cannot rewrite the gateway;
* every auto rule expires (sooner when broad) and is renewed only when the attack is seen again;
* one-click undo and a global pause switch stay with the defender;
* every apply, hold, undo and expiry is written to the audit log.

The decision (``decide``) is a pure function so it can be tested without a database or Nginx.
"""
from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Iterable
from dataclasses import dataclass
from typing import Any

import database
import pipeline

log = logging.getLogger("beartrap.autovax")

# Harmless sample requests, one per attack class, used to show the gateway really refuses the attack once the rule is live.
# They are fixed strings (never attacker text) and only ever sent to the gateway's own address.
SAMPLES: dict[str, str] = {
    "SQLI": "/?q=union%20select%201",
    "XSS": "/?q=%3Cscript%3E",
    "PATH_TRAVERSAL": "/?f=%2e%2e%2fetc%2fpasswd",
    "REVERSE_SHELL": "/?c=/dev/tcp/10.0.0.1/4444",
    "RCE": "/?c=wget%20http://x",
}
VERIFY_TRIES = 6
VERIFY_WAIT_S = 1.5

DEFAULT_TTL_S = 24 * 3600
BROAD_TTL_S = 6 * 3600
BROAD_TOKEN_LEN = 4          # a signature alternative this short matches a lot of traffic
SETTING_KEY = "auto_apply"
REAL_HOLD_REASON = "Real server: needs a person's approval"

# Requests a real visitor or the portal itself makes (as Nginx sees `$request_uri`). A rule that matches any of these
# would block normal traffic, so it is held instead of applied.
BENIGN_URIS: tuple[str, ...] = (
    "/", "/admin", "/login", "/terminal", "/index.html", "/robots.txt", "/favicon.ico",
    "/assets/index-D2RLwyOB.js", "/assets/index-CVBhmUXX.css", "/assets/jetbrains-mono-latin-400-normal-V6pRDFza.woff2",
    "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/console/overview", "/api/v1/shell/session",
    "/api/v1/files/Q4_payroll_backup.html", "/api/v1/files/readme_temp.txt", "/api/v1/files/.env.bak",
    "/ws/shell/6f1c0d2e-5b7a-4c3e-9a41-2d8f7b6c1e90", "/s/6f1c0d2e-5b7a-4c3e-9a41-2d8f7b6c1e90.gif",
    "/?utm_source=newsletter&utm_medium=email&utm_campaign=q4", "/login?next=%2Fadmin", "/admin?tab=overview&page=2",
    "/?q=reset+password", "/?q=quarterly+report", "/?q=how+to+join+a+team", "/?q=office+hours", "/?lang=en-US&ref=home",
    "/?name=O%27Brien", "/?redirect=/admin&lang=en-US", "/?page=1&sort=name", "/?search=accounts+payable", "/?id=1042",
    "/admin/users?role=analyst&active=true", "/api/v1/files/Q4_payroll_backup.html?download=1",
)


@dataclass(frozen=True)
class Decision:
    action: str            # "apply" | "hold" | "skip"
    reason: str = ""
    ttl_s: int = DEFAULT_TTL_S


def signature_alternatives(signature: str) -> list[str]:
    return [t for t in signature.strip("()").split("|") if t]


def ttl_for(signature: str) -> int:
    """Broad rules (a very short alternative such as `1=1` or `nc.+-e`) expire sooner than specific ones."""
    alts = signature_alternatives(signature)
    return BROAD_TTL_S if alts and min(len(a) for a in alts) <= BROAD_TOKEN_LEN else DEFAULT_TTL_S


def benign_matches(signature: str, corpus: Iterable[str] = BENIGN_URIS) -> list[str]:
    """Requests from the benign corpus that the Nginx pattern `~* signature` would also match."""
    try:
        rx = re.compile(signature, re.IGNORECASE)
    except re.error:
        return list(corpus)[:1] or ["(pattern does not compile)"]
    return [uri for uri in corpus if rx.search(uri)]


def decide(rule: dict[str, Any], *, enabled: bool, applied_last_hour: int, cap_per_hour: int,
           extra_benign: Iterable[str] = ()) -> Decision:
    """Should this PENDING rule go live now?"""
    if rule.get("target", "honeynet") != "honeynet":
        # A real production server: never auto-applied, whatever the switch or the tests say. A person must approve.
        return Decision("hold", REAL_HOLD_REASON)
    if not enabled:
        return Decision("skip", "auto-apply is paused")
    hits = benign_matches(rule.get("signature") or "", [*BENIGN_URIS, *extra_benign])
    if hits:
        return Decision("hold", f"would also block normal traffic, e.g. {hits[0]}")
    if applied_last_hour >= cap_per_hour:
        return Decision("hold", f"hourly auto-apply cap reached ({cap_per_hour})")
    return Decision("apply", "passed the benign-traffic test", ttl_for(rule.get("signature") or ""))


class AutoVaccinator:
    """Applies, holds, renews and expires rules. Runs in the background so the attacker's command is never delayed."""

    def __init__(self, *, pool: Any, hub: Any, vaccinator: Any, enabled_default: bool, cap_per_hour: int,
                 probe_base: str | None = None) -> None:
        self.pool = pool
        self.hub = hub
        self.vaccinator = vaccinator
        self.enabled_default = enabled_default
        self.cap = cap_per_hour
        self.probe_base = probe_base.rstrip("/") if probe_base else None
        self._tasks: set[asyncio.Task[None]] = set()
        self._sweeper: asyncio.Task[None] | None = None

    # ---- switch
    async def enabled(self) -> bool:
        val = await database.get_setting(self.pool, SETTING_KEY)
        return self.enabled_default if val is None else val == "1"

    async def set_enabled(self, on: bool, actor: str = "defender") -> None:
        await database.set_setting(self.pool, SETTING_KEY, "1" if on else "0")
        await self.audit(None, "resume" if on else "pause", actor, "auto-apply " + ("resumed" if on else "paused"))
        await self.hub.broadcast("defence_status", "", await self.status())

    async def status(self) -> dict[str, Any]:
        return {
            "enabled": await self.enabled(),
            "cap_per_hour": self.cap,
            "applied_last_hour": await database.count_audit_since(self.pool, "auto_apply", 3600),
            "default_ttl_s": DEFAULT_TTL_S,
            "broad_ttl_s": BROAD_TTL_S,
        }

    # ---- scheduling
    def schedule(self, rule: dict[str, Any], session: dict[str, Any] | None) -> None:
        task = asyncio.create_task(self._safe(self.process(rule, session)))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def start_sweeper(self, interval_s: float = 60.0) -> None:
        self._sweeper = asyncio.create_task(self._safe(self._sweep_loop(interval_s)))

    async def stop(self) -> None:
        for task in (*self._tasks, self._sweeper):
            if task is not None:
                task.cancel()

    async def _safe(self, coro: Awaitable[None]) -> None:
        try:
            await coro
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("auto-vaccination step failed")

    # ---- the decision and the apply
    async def process(self, rule: dict[str, Any], session: dict[str, Any] | None) -> None:
        decision = decide(
            rule, enabled=await self.enabled(),
            applied_last_hour=await database.count_audit_since(self.pool, "auto_apply", 3600), cap_per_hour=self.cap,
        )
        if decision.action == "skip":
            return
        if decision.action == "hold":
            updated = await database.hold_rule(self.pool, rule["id"], decision.reason)
            await self.audit(rule["id"], "hold", "engine", decision.reason)
            if updated:
                await self.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
            return
        before = await self._probe(rule)
        applied = await database.list_applied_rules(self.pool)
        candidate = [r for r in applied if r["id"] != rule["id"]] + [rule]
        ok, message = await self.vaccinator.apply_ruleset(candidate)
        if not ok:
            reason = f"gateway did not accept the rule: {message}"
            updated = await database.hold_rule(self.pool, rule["id"], reason)
            await self.audit(rule["id"], "failed", "engine", reason)
            if updated:
                await self.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
            return
        updated = await database.mark_rule_auto_applied(self.pool, rule["id"], decision.ttl_s)
        await self.audit(rule["id"], "auto_apply", "engine", f"{rule['attack']} rule applied, expires in {decision.ttl_s // 3600} h")
        await self.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
        await self.hub.broadcast("defence_activity", rule.get("session_id") or "", {"kind": "auto_apply", "rule": updated, "message": message})
        if before is not None:
            task = asyncio.create_task(self._safe(self._verify(rule, before)))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        if session:
            await pipeline.record_and_broadcast(
                self.pool, self.hub, session, event_type="DEFENDER_ACTION",
                input_payload=f"Auto-applied vaccination rule #{rule['id']} ({rule['attack']})", response_text=message,
                source="STATIC", started_monotonic=0.0, latency_ms=0, mitre_id="T0000", mitre_name="Defender Response",
            )

    # ---- the "before and after" check
    def _sample_for(self, rule: dict[str, Any]) -> str | None:
        """A fixed sample for this attack class, but only if the rule's own pattern would match it."""
        sample = SAMPLES.get(str(rule.get("attack")))
        if not sample or not self.probe_base:
            return None
        try:
            matches = re.search(rule.get("signature") or "", sample, re.IGNORECASE)
        except re.error:
            return None
        return sample if matches else None

    async def _probe(self, rule: dict[str, Any]) -> int | None:
        """Status the gateway gives the sample request now (None when there is nothing to check)."""
        sample = self._sample_for(rule)
        if sample is None:
            return None
        try:
            import httpx  # local import: the unit tests run without a gateway

            async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
                return (await client.get(self.probe_base + sample, headers={"User-Agent": "beartrap-gateway-check"})).status_code
        except Exception:
            return None

    async def _verify(self, rule: dict[str, Any], before: int) -> None:
        """The gateway reloads a moment after the rule is written; ask again until it refuses, then report both codes."""
        after: int | None = None
        for _ in range(VERIFY_TRIES):
            await asyncio.sleep(VERIFY_WAIT_S)
            after = await self._probe(rule)
            if after == 403:
                break
        if after is None:
            return
        ok = after == 403
        text = f"Gateway check, {rule['attack']}: sample request {before} before, {after} after" + (" (blocked)" if ok and before != 403 else " (already refused by an earlier rule)" if ok else " (not blocked yet)")
        await self.audit(rule["id"], "verify", "engine", text)
        await self.hub.broadcast("defence_activity", rule.get("session_id") or "", {"kind": "verified", "rule": rule, "before": before, "after": after, "message": text})

    async def renew(self, rule: dict[str, Any]) -> None:
        """The same attack came again: keep its auto rule alive (only touches auto rules that are live)."""
        if rule.get("status") == "APPLIED" and rule.get("auto"):
            updated = await database.renew_auto_rule(self.pool, rule["id"], ttl_for(rule.get("signature") or ""))
            if updated:
                await self.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)

    # ---- expiry
    async def _sweep_loop(self, interval_s: float) -> None:
        while True:
            await asyncio.sleep(interval_s)
            await self.expire_due()

    async def expire_due(self) -> int:
        due = await database.list_expired_auto_rules(self.pool)
        if not due:
            return 0
        due_ids = {r["id"] for r in due}
        remaining = [r for r in await database.list_applied_rules(self.pool) if r["id"] not in due_ids]
        ok, message = await self.vaccinator.apply_ruleset(remaining)
        if not ok:
            log.warning("could not expire auto rules: %s", message)
            return 0
        for rule in due:
            updated = await database.update_rule_status(self.pool, rule["id"], "ROLLED_BACK")
            await self.audit(rule["id"], "expire", "engine", f"{rule['attack']} rule expired and was removed")
            await self.hub.broadcast("rule_updated", rule.get("session_id") or "", updated)
            await self.hub.broadcast("defence_activity", rule.get("session_id") or "", {"kind": "expire", "rule": updated, "message": "expired"})
        return len(due)

    async def audit(self, rule_id: int | None, action: str, actor: str, detail: str) -> None:
        row = await database.add_audit(self.pool, rule_id=rule_id, action=action, actor=actor, detail=detail)
        await self.hub.broadcast("defence_audit", "", row)

