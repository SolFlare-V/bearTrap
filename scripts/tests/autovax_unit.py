"""Unit tests for auto-vaccination (middleware/autovax.py): the decision, the guardrails and the apply / expire flow.

No Docker, database or Nginx: the database functions and the gateway are replaced by in-memory fakes.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.join(ROOT, "backend") if os.path.isdir(os.path.join(ROOT, "backend")) else "/app"
sys.path.insert(0, BACKEND)

try:
    import asyncpg  # noqa: F401
except ImportError:  # local run without the engine's dependencies
    stub = types.ModuleType("asyncpg")
    stub.Pool = object
    stub.Record = dict
    stub.PostgresError = Exception
    stub.InterfaceError = Exception
    sys.modules["asyncpg"] = stub

import database  # noqa: E402
from middleware import autovax  # noqa: E402

passed = failed = 0


def check(cond: bool, msg: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {msg}")
    else:
        failed += 1
        print(f"  FAIL  {msg}  {detail[:300]}")


# ------------------------------------------------------------------ in-memory stand-ins
RULES: dict[int, dict] = {}
AUDIT: list[dict] = []
SETTINGS: dict[str, str] = {}
NOW = {"t": 1_000_000.0}


def _snapshot(rule):
    return dict(rule) if rule else None


async def _list_applied(pool):
    return [_snapshot(r) for r in sorted(RULES.values(), key=lambda r: r["id"]) if r["status"] == "APPLIED"]


async def _mark_auto(pool, rid, ttl):
    r = RULES[rid]
    r.update(status="APPLIED", auto=True, hold_reason=None, expires_at=NOW["t"] + ttl)
    return _snapshot(r)


async def _hold(pool, rid, reason):
    r = RULES[rid]
    if r["status"] != "PENDING":
        return None
    r["hold_reason"] = reason
    return _snapshot(r)


async def _update_status(pool, rid, status):
    r = RULES[rid]
    r["status"] = status
    if status in ("APPLIED", "ROLLED_BACK"):
        r["hold_reason"] = None
    if status == "APPLIED":
        r["auto"], r["expires_at"] = False, None
    return _snapshot(r)


async def _expired(pool):
    return [_snapshot(r) for r in RULES.values() if r["status"] == "APPLIED" and r["auto"] and r["expires_at"] is not None and r["expires_at"] <= NOW["t"]]


async def _renew(pool, rid, ttl):
    r = RULES[rid]
    if not (r["auto"] and r["status"] == "APPLIED"):
        return None
    r["expires_at"] = max(r["expires_at"], NOW["t"] + ttl)
    return _snapshot(r)


async def _add_audit(pool, *, rule_id, action, actor, detail=""):
    row = {"id": len(AUDIT) + 1, "rule_id": rule_id, "action": action, "actor": actor, "detail": detail}
    AUDIT.append(row)
    return row


async def _count_audit(pool, action, seconds):
    return sum(1 for a in AUDIT if a["action"] == action)


async def _get_setting(pool, key, default=None):
    return SETTINGS.get(key, default)


async def _set_setting(pool, key, value):
    SETTINGS[key] = value


database.list_applied_rules, database.mark_rule_auto_applied, database.hold_rule = _list_applied, _mark_auto, _hold
database.update_rule_status, database.list_expired_auto_rules, database.renew_auto_rule = _update_status, _expired, _renew
database.add_audit, database.count_audit_since, database.get_setting, database.set_setting = _add_audit, _count_audit, _get_setting, _set_setting


class FakeHub:
    def __init__(self):
        self.messages = []

    async def broadcast(self, kind, sid, payload):
        self.messages.append((kind, payload))


class FakeVaccinator:
    def __init__(self):
        self.live: list[dict] = []
        self.fail = False

    async def apply_ruleset(self, rules, **kw):
        if self.fail:
            return False, "nginx -t failed"
        self.live = list(rules)
        return True, "applied"


def new_rule(rid, signature, attack="SQLI", target="honeynet"):
    RULES[rid] = {"id": rid, "session_id": None, "attack": attack, "signature": signature, "nginx_rule": f'if ($request_uri ~* "{signature}") {{ return 403; }}',
                  "status": "PENDING", "auto": False, "expires_at": None, "hold_reason": None, "target": target}
    return _snapshot(RULES[rid])


async def main() -> int:
    print("== 1. The decision (pure)")
    sigs = json.load(open(os.path.join(BACKEND, "data", "signatures.json"), encoding="utf-8"))
    for item in sigs:
        d = autovax.decide({"signature": item["signature"]}, enabled=True, applied_last_hour=0, cap_per_hour=12)
        check(d.action == "apply", f"built-in {item['attack']} signature passes the benign-traffic test", d.reason)
    d = autovax.decide({"signature": "(admin|login)"}, enabled=True, applied_last_hour=0, cap_per_hour=12)
    check(d.action == "hold" and "normal traffic" in d.reason and "/admin" in d.reason, "a rule that would block /admin is held", d.reason)
    d = autovax.decide({"signature": "(select)"}, enabled=True, applied_last_hour=0, cap_per_hour=12, extra_benign=["/?q=select+a+plan"])
    check(d.action == "hold", "extra benign traffic can be added to the test", d.reason)
    d = autovax.decide({"signature": "(%3cscript)"}, enabled=False, applied_last_hour=0, cap_per_hour=12)
    check(d.action == "skip", "paused: nothing is applied")
    d = autovax.decide({"signature": "(%3cscript)"}, enabled=True, applied_last_hour=12, cap_per_hour=12)
    check(d.action == "hold" and "cap" in d.reason, "hourly cap: held for a person", d.reason)
    check(autovax.ttl_for("(union.+select|%27.+or.+1=1|1=1)") == autovax.BROAD_TTL_S, "a broad rule (short alternative) expires sooner")
    check(autovax.ttl_for("(%3cscript|javascript:)") == autovax.DEFAULT_TTL_S, "a specific rule gets the normal lifetime")
    check(autovax.benign_matches("([") != [], "a pattern that does not compile is treated as unsafe")

    print("== 2. Apply, hold, renew, expire, pause")
    hub, vac = FakeHub(), FakeVaccinator()
    av = autovax.AutoVaccinator(pool=None, hub=hub, vaccinator=vac, enabled_default=True, cap_per_hour=2)

    r1 = new_rule(1, "(%3cscript|javascript:)", "XSS")
    await av.process(r1, None)
    check(RULES[1]["status"] == "APPLIED" and RULES[1]["auto"] and RULES[1]["expires_at"] > NOW["t"], "a safe rule is applied by the engine with an expiry")
    check([r["id"] for r in vac.live] == [1], "and it reached the gateway")
    check(any(a["action"] == "auto_apply" for a in AUDIT), "the apply is audited")
    check(any(k == "defence_activity" for k, _p in hub.messages), "the dashboard is told")

    r2 = new_rule(2, "(admin)")
    await av.process(r2, None)
    check(RULES[2]["status"] == "PENDING" and "normal traffic" in RULES[2]["hold_reason"], "an unsafe rule stays PENDING with the reason")
    check([r["id"] for r in vac.live] == [1], "and never reached the gateway")
    check(any(a["action"] == "hold" for a in AUDIT), "the hold is audited")

    r3 = new_rule(3, "(/dev/tcp/|mkfifo)", "REVERSE_SHELL")
    await av.process(r3, None)
    r4 = new_rule(4, "(%2e%2e%2f|proc/self/environ)", "PATH_TRAVERSAL")
    await av.process(r4, None)
    check(RULES[3]["status"] == "APPLIED" and RULES[4]["status"] == "PENDING" and "cap" in RULES[4]["hold_reason"], "the hourly cap holds the third rule")

    old = RULES[1]["expires_at"]
    NOW["t"] += 3600
    await av.renew(_snapshot(RULES[1]))
    check(RULES[1]["expires_at"] > old, "seeing the attack again renews the expiry")
    check(RULES[2]["status"] == "PENDING" and RULES[2]["expires_at"] is None, "renewal never touches other rules")

    NOW["t"] = RULES[3]["expires_at"] + 1
    n = await av.expire_due()
    check(n >= 1 and RULES[3]["status"] == "ROLLED_BACK", "an expired auto rule is rolled back")
    check(3 not in [r["id"] for r in vac.live], "and removed from the gateway")
    check(any(a["action"] == "expire" for a in AUDIT), "the expiry is audited")

    RULES[9] = {"id": 9, "status": "APPLIED", "auto": False, "expires_at": None, "attack": "SQLI", "signature": "(x)", "session_id": None, "hold_reason": None, "nginx_rule": ""}
    NOW["t"] += 10 ** 7
    await av.expire_due()
    check(RULES[9]["status"] == "APPLIED", "rules a person approved never expire by themselves")

    vac.fail = True
    r5 = new_rule(5, "(wget%20http)", "RCE")
    av2 = autovax.AutoVaccinator(pool=None, hub=hub, vaccinator=vac, enabled_default=True, cap_per_hour=50)
    await av2.process(r5, None)
    check(RULES[5]["status"] == "PENDING" and "did not accept" in RULES[5]["hold_reason"], "if the gateway refuses, the rule is held, not lost")
    vac.fail = False

    print("== 3. Pause switch")
    await av.set_enabled(False)
    r6 = new_rule(6, "(sleep%20[0-9]+)", "RCE")
    await av.process(r6, None)
    check(RULES[6]["status"] == "PENDING" and RULES[6]["hold_reason"] is None, "paused: the rule waits quietly")
    check(any(a["action"] == "pause" for a in AUDIT), "the pause is audited")
    await av.set_enabled(True)
    check((await av.status())["enabled"] is True and any(a["action"] == "resume" for a in AUDIT), "resume works and is audited")
    av.cap = 99
    await av.process(_snapshot(RULES[6]), None)
    check(RULES[6]["status"] == "APPLIED", "after resume the waiting rule applies")

    print("== 4. Before and after check")
    avp = autovax.AutoVaccinator(pool=None, hub=hub, vaccinator=vac, enabled_default=True, cap_per_hour=50, probe_base="http://gateway.invalid")
    sql = {"id": 70, "attack": "SQLI", "signature": "(union.+select|1=1)", "session_id": None}
    check(avp._sample_for(sql) is not None, "a fixed sample is chosen when the rule would match it")
    check(avp._sample_for({"id": 71, "attack": "SQLI", "signature": "(nomatch)"}) is None, "no check when the rule would not match its sample")
    check(av._sample_for(sql) is None, "no check when no gateway address is configured")
    codes = iter([403])
    async def fake_probe(rule):
        return next(codes)
    avp._probe = fake_probe
    autovax.VERIFY_WAIT_S = 0
    n_audit = len(AUDIT)
    await avp._verify(sql, 200)
    check(any(a["action"] == "verify" and "200 before, 403 after" in a["detail"] for a in AUDIT[n_audit:]), "the audit records 200 before and 403 after")
    check(any(k == "defence_activity" and p.get("after") == 403 for k, p in hub.messages), "the dashboard is told the gateway now refuses it")
    print("== 5. Target-aware rules")
    safe = "(%3cscript|javascript:)"
    d = autovax.decide({"signature": safe, "target": "honeynet"}, enabled=True, applied_last_hour=0, cap_per_hour=12)
    check(d.action == "apply", "honeynet target behaves as before (benign-safe rule applies)", d.reason)
    d = autovax.decide({"signature": safe}, enabled=True, applied_last_hour=0, cap_per_hour=12)
    check(d.action == "apply", "a rule with no target defaults to honeynet behaviour", d.reason)
    d = autovax.decide({"signature": safe, "target": "real"}, enabled=True, applied_last_hour=0, cap_per_hour=12)
    check(d.action == "hold" and "Real server" in d.reason and "approval" in d.reason, "real target: benign-safe rule is still held", d.reason)
    d = autovax.decide({"signature": safe, "target": "real"}, enabled=False, applied_last_hour=0, cap_per_hour=12)
    check(d.action == "hold", "real target is held even when auto-apply is paused")
    avr = autovax.AutoVaccinator(pool=None, hub=hub, vaccinator=vac, enabled_default=True, cap_per_hour=50)
    live_before = [r["id"] for r in vac.live]
    n_audit = len(AUDIT)
    rr = new_rule(80, "(wget%20http)", "RCE", target="real")
    await avr.process(rr, None)
    check(RULES[80]["status"] == "PENDING" and "Real server" in (RULES[80]["hold_reason"] or ""), "real rule stays PENDING with a clear hold reason")
    check([r["id"] for r in vac.live] == live_before, "and never reached the gateway")
    check(any(a["action"] == "hold" and a["rule_id"] == 80 for a in AUDIT[n_audit:]), "the real-server hold is audited")
    check(not any(a["action"] == "auto_apply" and a["rule_id"] == 80 for a in AUDIT), "no auto_apply audit for a real rule")
    ho = new_rule(81, "(wget%20http)", "RCE")
    await avr.process(ho, None)
    check(RULES[81]["status"] == "APPLIED" and RULES[81]["auto"], "a honeynet rule with the same pattern still auto-applies")
    import inspect
    check(inspect.signature(database.create_rule_if_new).parameters["target"].default == "honeynet", "database.create_rule_if_new accepts target (default honeynet)")
    await _update_status(None, 80, "APPLIED")
    check(RULES[80]["status"] == "APPLIED" and RULES[80]["target"] == "real", "an explicit approval applies a real rule")

    print(f"\nRESULT: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
