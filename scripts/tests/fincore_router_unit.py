"""Unit tests for the Fincore gateway hostile list (middleware/fincore_router.py) and its config.

No Docker, database or Nginx: the shared volume is a temporary directory and the clock is a fake.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.join(ROOT, "backend") if os.path.isdir(os.path.join(ROOT, "backend")) else "/app"
sys.path.insert(0, BACKEND)

from middleware import fincore_router as fr  # noqa: E402

passed = failed = 0


def check(cond: bool, label: str) -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {label}")
    else:
        failed += 1
        print(f"  FAIL {label}")


def refused(ip) -> bool:
    try:
        fr.validate_ip(ip)
    except ValueError:
        return True
    return False


class Clock:
    def __init__(self) -> None:
        self.t = 1_000_000.0

    def __call__(self) -> float:
        return self.t


def candidate_ips(d: str) -> list[str] | None:
    p = os.path.join(d, fr.CANDIDATE)
    if not os.path.exists(p):
        return None
    text = open(p, encoding="utf-8").read()
    assert fr.validate_conf(text), "published candidate must satisfy the sidecar grammar"
    return [ln.split(" ")[0] for ln in text.splitlines() if ln and not ln.startswith("#")]


async def main() -> int:
    print("== 1. Address validation")
    check(fr.validate_ip(" 8.8.8.8 ") == "8.8.8.8", "a public IPv4 address is accepted and trimmed")
    check(fr.validate_ip("2606:4700:4700:0:0:0:0:1111") == "2606:4700:4700::1111", "a public IPv6 address is normalised")
    for bad in ("127.0.0.1", "::1", "10.1.2.3", "172.16.0.9", "172.31.255.255", "192.168.1.1", "169.254.1.1", "100.64.0.1",
                "0.0.0.0", "224.0.0.1", "255.255.255.255", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::", "::ffff:8.8.8.8",
                "203.0.113.5", "8.8.8.0/24", "8.8.8.8; deny all", "8.8.8.8 1;", "8.8.8.8\n1.1.1.1", "", "not-an-ip", "999.1.1.1", None, 5):
        check(refused(bad), f"refused: {bad!r}")
    check(not refused("172.32.0.1") and not refused("100.128.0.1"), "ranges next to private blocks are still public")

    print("== 2. Config grammar (same lines the sidecar accepts)")
    good = fr.render_conf([{"ip": "8.8.8.8"}, {"ip": "2606:4700:4700::1111"}], "fc-abc123")
    check(fr.validate_conf(good), "a rendered list is valid")
    check(fr.validate_conf(fr.render_conf([], "fc-empty")), "an empty list (everyone back to the real server) is valid")
    check(not fr.validate_conf(good.replace("# id: fc-abc123\n", "")), "the id line is mandatory")
    check(not fr.validate_conf(good + "deny all;\n"), "a foreign directive is rejected")
    check(not fr.validate_conf(good + "8.8.4.4 1; } server {\n"), "config injection is rejected")
    check(not fr.validate_conf(good + "10.0.0.1 1;\n"), "a private address in the list is rejected")
    check(not fr.validate_conf(good + "8.8.8.0/24 1;\n"), "a network is rejected (single hosts only)")
    check(fr.clean_detail('x"; deny all; {$a}\n') == "x deny all a", "free text is stripped to a safe character set")

    sh = open(os.path.join(ROOT, "fincore", "gateway", "reload_watcher.sh"), encoding="utf-8").read()
    v4 = re.search(r"^V4='(.*)'$", sh, re.M).group(1)
    v6 = re.search(r"^V6='(.*)'$", sh, re.M).group(1)
    check(v4 == fr._V4 and v6 == fr._V6, "the Python grammar equals the sidecar's grammar")
    check("PRIVATE=" in sh and "nginx -t" in sh and "kill -HUP 1" in sh, "the sidecar refuses private addresses and validates before reload")
    conf = open(os.path.join(ROOT, "fincore", "gateway", "nginx.conf"), encoding="utf-8").read()
    check("include /etc/nginx/fincore/fincore_hostile.conf;" in conf and "geo $fc_hostile_ip" in conf, "the gateway reads the hostile list through geo")
    check("return 30" not in conf and "proxy_pass $fc_upstream;" in conf, "routing is a proxy, never a redirect")

    print("== 3. Approval flow")
    with tempfile.TemporaryDirectory() as d:
        clock = Clock()
        r = fr.FincoreRouter(d, ttl_s=3600, pending_ttl_s=7200, clock=clock)
        for bad_source in ("scanner", "signature", "manual", ""):
            try:
                await r.add("8.8.8.8", bad_source)
                ok = False
            except ValueError:
                ok = True
            check(ok, f"source {bad_source!r} is refused (high-confidence signals only)")
        try:
            await r.add("10.0.0.5", "bait_path")
            ok = False
        except ValueError:
            ok = True
        check(ok, "a private address is refused even with a good source")
        check(await r.report("127.0.0.1", "honeytoken") is None, "report() swallows a refused address instead of raising")
        check(candidate_ips(d) is None, "nothing is published for refused input")

        e = await r.add("8.8.8.8", "bait_path", "GET /.env")
        check(e["status"] == "pending" and e["approved_at"] is None, "a new entry starts PENDING")
        check(candidate_ips(d) == [], "a pending entry is NOT sent to the gateway")
        e = await r.add("8.8.8.8", "bait_path")
        check(e["hits"] == 2 and e["status"] == "pending", "a repeat hit counts but does not approve")

        out = await r.approve("8.8.8.8")
        check(out and out["status"] == "approved" and out["approved_by"] == "defender", "a defender approval is recorded")
        check(candidate_ips(d) == ["8.8.8.8"], "an approved entry is published to the gateway")
        check(await r.approve("1.1.1.1") is None, "approving an unknown entry returns nothing")

        await r.add("1.1.1.1", "honeytoken", "planted credential used")
        check(candidate_ips(d) == ["8.8.8.8"], "a second pending entry is still not published")
        st = await r.status()
        check(st["pending"] == 1 and st["approved"] == 1 and st["auto_route"] is False, "status counts pending and approved")

        check(await r.remove("8.8.8.8") is True, "removal (operator override) succeeds")
        check(candidate_ips(d) == [], "the removed address is gone from the gateway list")
        check(await r.remove("8.8.8.8") is False, "removing twice reports nothing to remove")

        await r.approve("1.1.1.1")
        clock.t += 3601
        await r.sweep()
        check(candidate_ips(d) == [] and (await r.status())["entries"] == [], "an approved entry expires")
        await r.add("9.9.9.9", "bait_path")
        clock.t += 7201
        check((await r.status())["entries"] == [], "an unapproved entry expires too")

        # A tampered state file can never push a bad address to the gateway.
        with open(os.path.join(d, fr.STATE_FILE), "w", encoding="utf-8") as f:
            json.dump({"entries": {"10.0.0.1": {"ip": "10.0.0.1", "status": "approved", "expires_at": clock.t + 999},
                                   "8.8.4.4": {"ip": "8.8.4.4", "status": "approved", "expires_at": clock.t + 999}}}, f)
        await r.sweep()
        check(candidate_ips(d) == ["8.8.4.4"], "a hand-edited state file cannot publish a private address")
        check(not os.path.exists(os.path.join(d, fr.CANDIDATE_TMP)), "no temporary file is left behind")

    print("== 4. Auto-route flag (zero-false-positive signals only)")
    with tempfile.TemporaryDirectory() as d:
        r = fr.FincoreRouter(d, auto_route=True, clock=Clock())
        e = await r.add("8.8.8.8", "honeytoken")
        check(e["status"] == "approved" and e["approved_by"].startswith("auto"), "with the flag on, a honeytoken use is auto-approved")
        e = await r.add("1.1.1.1", "bait_path")
        check(e["status"] == "approved", "with the flag on, a bait-path hit is auto-approved")
        check(sorted(candidate_ips(d)) == ["1.1.1.1", "8.8.8.8"], "auto-approved entries are published")
        check(await r.report("192.168.0.4", "bait_path") is None and len(candidate_ips(d)) == 2, "private addresses are still never routed")

    print("== 5. Settings")
    env = {"DATABASE_URL": "postgresql://u:p@h/d", "DASH_TOKEN": "x" * 12, "COOKIE_SECRET": "y" * 16}
    saved = {k: os.environ.get(k) for k in list(env) + ["FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE", "FINCORE_EXCHANGE_DIR", "FINCORE_HOSTILE_TTL_S"]}
    try:
        os.environ.update(env)
        for k in ("FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE", "FINCORE_EXCHANGE_DIR", "FINCORE_HOSTILE_TTL_S"):
            os.environ.pop(k, None)
        import config
        s = config.load_settings()
        check(s.fincore_auto_route_high_confidence is False, "FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE defaults to false")
        check(s.fincore_exchange_dir == "/fincore_exchange" and s.fincore_hostile_ttl_s == 21600, "exchange dir and TTL have safe defaults")
        os.environ["FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE"] = "true"
        os.environ["FINCORE_HOSTILE_TTL_S"] = "900"
        s = config.load_settings()
        check(s.fincore_auto_route_high_confidence is True and s.fincore_hostile_ttl_s == 900, "the flag and TTL can be set")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    print(f"\nRESULT: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
