"""Phase 4 live verification inside backend container:
- Profiler: bot burst -> AUTOMATED_BOT; human cadence + typo -> HUMAN_OPERATOR
- MITRE ATT&CK tags stored on events
- Canaries: FILE (Q4_payroll_backup.html + /s/{id}.gif), URL (readme_temp.txt + /s/{id}), CREDENTIAL (FinC0re_Pr0d#2025 vs wrong password)
- Auto-Vaccination: SQLi -> PENDING -> POST /api/vaccinate/{id} -> Nginx rejects URI & engine rejects POST -> undo -> allowed again; bad rule leaves config intact
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import sys

import asyncpg
import httpx
import websockets

PUB = "http://nginx:8080"
PUBWS = "ws://nginx:8080"
DASH = "http://nginx:8081"
LOCAL = {"Host": "127.0.0.1"}
TOKEN = os.environ["DASH_TOKEN"]
DSN = os.environ["DATABASE_URL"]

passed = failed = 0


def check(cond: bool, msg: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {msg}")
    else:
        failed += 1
        print(f"  FAIL  {msg}  {detail}")


async def defender_client() -> httpx.AsyncClient:
    c = httpx.AsyncClient(timeout=15.0)
    r = await c.post(f"{DASH}/api/auth/login", json={"token": TOKEN}, headers=LOCAL)
    assert r.status_code == 204, r.status_code
    return c


async def main() -> int:
    dash = await defender_client()
    pool = await asyncpg.create_pool(DSN, min_size=1, max_size=3)

    # Connect dashboard WS to verify live broadcasts (use TCP socket to nginx:8081 with Host: 127.0.0.1)
    dash_cookie = "; ".join(f"{c.name}={c.value}" for c in dash.cookies.jar)
    raw_sock = socket.create_connection(("nginx", 8081), timeout=10)
    dash_ws = await websockets.connect(
        "ws://127.0.0.1:8081/ws/dashboard",
        sock=raw_sock,
        additional_headers={"Cookie": dash_cookie},
        max_size=None,
    )
    ws_msgs: list[dict] = []

    async def pump_ws() -> None:
        try:
            while True:
                raw = await dash_ws.recv()
                ws_msgs.append(json.loads(raw))
        except Exception:
            pass

    pump_task = asyncio.create_task(pump_ws())

    try:
        # ------------------------------------------------------------------ 1. Bot attack + SQLi rule
        print("== 1. Bot classification + MITRE + PENDING rule")
        # rules are de-duplicated per attack, so start from a clean slate for the one this test creates
        await pool.execute("DELETE FROM rules WHERE attack = 'SQLI' AND status <> 'APPLIED' OR (attack = 'SQLI' AND auto)")
        async with httpx.AsyncClient(headers={"User-Agent": "python-requests/2.31.0"}, timeout=15.0) as bot:
            r = await bot.post(f"{PUB}/api/v1/auth/login", json={"username": "' OR 1=1 --", "password": "x"})
            check(r.status_code == 200, "SQLi login succeeds in decoy")
            bot_sid = r.json()["session_id"]

            r_sh = await bot.post(f"{PUB}/api/v1/shell/session")
            check(r_sh.status_code == 200, "bot opens shell session")
            bot_cookie = "; ".join(f"{c.name}={c.value}" for c in bot.cookies.jar)
            ws = await websockets.connect(f"{PUBWS}/ws/shell/{bot_sid}", additional_headers={"Cookie": bot_cookie}, max_size=None)
            _ = await ws.recv()
            for cmd in ("whoami", "id", "uname -a", "cat /etc/passwd", "ls /opt/backups", "exit"):
                await ws.send(json.dumps({"cmd": cmd}))
                _ = await ws.recv()
            await ws.close()

        dos_bot = (await dash.get(f"{DASH}/api/sessions/{bot_sid}", headers=LOCAL)).json()
        check(dos_bot["session"]["actor"] == "AUTOMATED_BOT", f"bot classified AUTOMATED_BOT ({dos_bot['profile']})")
        check(dos_bot["profile"]["confidence"] >= 80, f"bot confidence >= 80% ({dos_bot['profile']['confidence']}%)")
        check(any(t["id"] == "T1190" for t in dos_bot["mitre_summary"]), "T1190 recorded on SQLi")
        check(any(t["id"] == "T1033" for t in dos_bot["mitre_summary"]), "T1033 recorded on whoami")

        rules = (await dash.get(f"{DASH}/api/rules", params={"session_id": bot_sid}, headers=LOCAL)).json()["rules"]
        sqli_rules = [ru for ru in rules if ru["attack"] == "SQLI" and ru.get("target", "honeynet") == "honeynet"]  # the real-server copy is held for a person and never touches the honeynet gateway
        check(len(sqli_rules) >= 1 and sqli_rules[0]["status"] in ("PENDING", "APPLIED"), "SQLi created a rule (PENDING, or auto-applied by the engine)")
        sqli_rule_id = sqli_rules[0]["id"]

        # ------------------------------------------------------------------ 2. Human attack + canaries
        print("== 2. Human classification + FILE/URL/CREDENTIAL canaries")
        async with httpx.AsyncClient(
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"},
            timeout=20.0,
        ) as hum:
            # Normal wrong password must NOT trigger CRED_USE
            r_bad = await hum.post(f"{PUB}/api/v1/auth/login", json={"username": "admin", "password": "not-a-canary-password"})
            check(r_bad.status_code == 401, "normal wrong password rejected 401")
            hum_sid = (await pool.fetchval("SELECT id::text FROM sessions ORDER BY started_at DESC LIMIT 1"))
            bad_evs = (await dash.get(f"{DASH}/api/events", params={"session_id": hum_sid}, headers=LOCAL)).json()["events"]
            check(not any(e["type"] == "CRED_USE" for e in bad_evs), "normal wrong password does NOT fire CRED_USE")

            await asyncio.sleep(0.85)
            r_ok = await hum.post(f"{PUB}/api/v1/auth/login", json={"username": "admin", "password": "admin123"})
            check(r_ok.status_code == 200, "human weak cred login succeeds")
            hum_sid = r_ok.json()["session_id"]

            hum_cookie = "; ".join(f"{c.name}={c.value}" for c in hum.cookies.jar)
            await hum.post(f"{PUB}/api/v1/shell/session")
            hws = await websockets.connect(f"{PUBWS}/ws/shell/{hum_sid}", additional_headers={"Cookie": hum_cookie}, max_size=None)
            _ = await hws.recv()
            for cmd in ("whoami", "sl", "ls -la /opt/backups", "cat /opt/backups/readme_temp.txt", "psql -h 10.24.8.14 -U svc_payroll fincore_prod", "FinC0re_Pr0d#2025", "\\q", "exit"):
                await asyncio.sleep(0.85)
                await hws.send(json.dumps({"cmd": cmd}))
                _ = await hws.recv()
            await hws.close()

            # Download Q4_payroll_backup.html (FILE canary) & trigger /s/{id}.gif
            r_dl = await hum.get(f"{PUB}/api/v1/files/Q4_payroll_backup.html")
            check(r_dl.status_code == 200 and "/s/" in r_dl.text, "bait HTML contains /s/<id>.gif beacon")
            m = re.search(r"(/s/[0-9a-f-]{36}\.gif)", r_dl.text)
            check(m is not None, "extracted GIF beacon URL")
            if m:
                r_gif = await hum.get(f"{PUB}{m.group(1)}")
                check(r_gif.status_code == 200 and r_gif.headers.get("content-type", "").startswith("image/gif"),
                      "beacon returns 1x1 image/gif")

            # Download readme_temp.txt (URL canary) & trigger /s/{id}
            r_txt = await hum.get(f"{PUB}/api/v1/files/readme_temp.txt")
            m_url = re.search(r"(/s/[0-9a-f-]{36})", r_txt.text)
            check(r_txt.status_code == 200 and m_url is not None, "readme_temp.txt contains URL canary")
            if m_url:
                r_hit = await hum.get(f"{PUB}{m_url.group(1)}")
                check(r_hit.status_code == 200, "URL canary beacon returns 200")

        dos_hum = (await dash.get(f"{DASH}/api/sessions/{hum_sid}", headers=LOCAL)).json()
        check(dos_hum["session"]["actor"] == "HUMAN_OPERATOR", f"human classified HUMAN_OPERATOR ({dos_hum['profile']})")
        check(dos_hum["session"]["end_reason"] == "HIGH_VALUE", f"canary hit set end_reason=HIGH_VALUE ({dos_hum['session']['end_reason']})")
        hum_evs = (await dash.get(f"{DASH}/api/events", params={"session_id": hum_sid}, headers=LOCAL)).json()["events"]
        check(any(e["type"] == "CRED_USE" for e in hum_evs), "FinC0re_Pr0d#2025 in psql fired CRED_USE")
        check(any(e["type"] == "CANARY_HIT" for e in hum_evs), "beacon fired CANARY_HIT")
        check(any(m["kind"] == "BAIT_OPENED" for m in dos_hum["milestones"]), "BAIT_OPENED milestone recorded")

        # ------------------------------------------------------------------ 3. Vaccination approve, block, undo, bad-rule safety
        print("== 3. Auto-Vaccination approve -> Nginx block -> undo -> safety")
        async with httpx.AsyncClient(timeout=10.0) as probe:
            cur = (await dash.get(f"{DASH}/api/rules", params={"session_id": bot_sid}, headers=LOCAL)).json()["rules"]
            cur = [ru for ru in cur if ru["id"] == sqli_rule_id]
            if cur and cur[0]["status"] == "APPLIED" and cur[0].get("auto"):
                auto_hit = await probe.get(f"{PUB}/?q=union%20select")
                check(auto_hit.status_code == 403, f"auto-applied rule already blocks at the gateway -> 403 (got {auto_hit.status_code})")
                r_u = await dash.post(f"{DASH}/api/vaccinate/{sqli_rule_id}/undo", headers=LOCAL)
                check(r_u.status_code == 200, "defender can undo an auto-applied rule")
            pre = await probe.get(f"{PUB}/?q=union%20select")
            check(pre.status_code == 200, f"before vaccination GET /?q=union%20select -> 200 (got {pre.status_code})")

            r_app = await dash.post(f"{DASH}/api/vaccinate/{sqli_rule_id}", headers=LOCAL)
            check(r_app.status_code == 200 and r_app.json()["rule"]["status"] == "APPLIED",
                  "POST /api/vaccinate/{id} applied rule")

            post_nginx = await probe.get(f"{PUB}/?q=union%20select")
            check(post_nginx.status_code == 403, f"after vaccination Nginx blocks GET /?q=union%20select -> 403 (got {post_nginx.status_code})")

            post_json = await probe.post(f"{PUB}/api/v1/auth/login", json={"username": "' OR 1=1 --", "password": "x"})
            check(post_json.status_code == 403, f"after vaccination engine blocks SQLi POST -> 403 (got {post_json.status_code})")

            r_undo = await dash.post(f"{DASH}/api/vaccinate/{sqli_rule_id}/undo", headers=LOCAL)
            check(r_undo.status_code == 200 and r_undo.json()["rule"]["status"] == "ROLLED_BACK",
                  "POST /api/vaccinate/{id}/undo rolled back rule")

            after_undo = await probe.get(f"{PUB}/?q=union%20select")
            check(after_undo.status_code == 200, f"after undo GET /?q=union%20select -> 200 (got {after_undo.status_code})")

        # Malicious / invalid rule safety test (must be rejected without breaking Nginx)
        bad_id = await pool.fetchval(
            "INSERT INTO rules (session_id, attack, signature, nginx_rule, status) "
            "VALUES ($1::uuid, 'SQLI', 'bad;sig', 'if ($request_uri ~* \"bad;sig\") { return 403; }', 'PENDING') RETURNING id",
            bot_sid,
        )
        r_fail = await dash.post(f"{DASH}/api/vaccinate/{bad_id}", headers=LOCAL)
        check(r_fail.status_code == 422 and r_fail.json()["rule"]["status"] == "FAILED",
              "unsafe signature rejected with 422 and status=FAILED")

        await asyncio.sleep(0.2)
        ws_types = {m.get("type") for m in ws_msgs}
        check("rule_created" in ws_types and "rule_updated" in ws_types, f"WS received rule events ({ws_types})")
        check("canary_alert" in ws_types, "WS received canary_alert")
        check("profile_updated" in ws_types, "WS received profile_updated")

        # Cleanup test rows
        await pool.execute("DELETE FROM rules WHERE session_id = ANY($1::uuid[])", [bot_sid, hum_sid])
        await pool.execute("DELETE FROM canaries WHERE session_id = ANY($1::uuid[])", [bot_sid, hum_sid])
        await pool.execute("DELETE FROM sessions WHERE id = ANY($1::uuid[])", [bot_sid, hum_sid])
        await pool.execute("UPDATE canaries SET triggered = FALSE, hit_count = 0, hit_ip = NULL, hit_ua = NULL, hit_at = NULL WHERE session_id IS NULL")
        # Demo reset: simulated (documentation-range) sessions go, real ones stay
        await pool.execute("INSERT INTO sessions (ip, surface) VALUES ('203.0.113.99', 'TERMINAL')")
        real = await pool.fetchval("SELECT COUNT(*) FROM sessions WHERE ip NOT LIKE '203.0.113.%' AND ip NOT LIKE '198.51.100.%' AND ip NOT LIKE '192.0.2.%'")
        r_reset = await dash.post(f"{DASH}/api/demo/reset", headers=LOCAL)
        check(r_reset.status_code == 200 and r_reset.json().get("ok"), f"POST /api/demo/reset ok ({r_reset.status_code})")
        left = await pool.fetchval("SELECT COUNT(*) FROM sessions WHERE ip = '203.0.113.99'")
        real_after = await pool.fetchval("SELECT COUNT(*) FROM sessions WHERE ip NOT LIKE '203.0.113.%' AND ip NOT LIKE '198.51.100.%' AND ip NOT LIKE '192.0.2.%'")
        check(left == 0 and real_after == real, "reset removes simulated sessions and leaves real ones")
    finally:
        pump_task.cancel()
        await dash_ws.close()
        await dash.aclose()
        await pool.close()

    print(f"\nRESULT: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

