"""Unit tests for the defence bundle (middleware/defense_bundle.py): pure text outputs, no database or network."""
from __future__ import annotations

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.join(ROOT, "backend") if os.path.isdir(os.path.join(ROOT, "backend")) else "/app"
sys.path.insert(0, BACKEND)

from middleware import defense_bundle as db  # noqa: E402

passed = failed = 0


def check(cond: bool, msg: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {msg}")
    else:
        failed += 1
        print(f"  FAIL  {msg}  {detail[:300]}")


def rule(rid, attack, sig, status="APPLIED"):
    return {"id": rid, "attack": attack, "signature": sig, "status": status,
            "nginx_rule": f'if ($request_uri ~* "{sig}") {{ return 403; }}'}


rules = [rule(1, "SQLI", "(union.+select|1=1)"), rule(2, "XSS", "(%3cscript)", "PENDING"), rule(3, "REVERSE_SHELL", "(/dev/tcp/|mkfifo)"),
         rule(4, "RCE", "bad;sig'x", "APPLIED")]

print("== Nginx and Sigma")
n = db.nginx_text(rules)
check("rule #1 SQLI" in n and "rule #3 REVERSE_SHELL" in n, "applied rules are in the Nginx text")
check("rule #2" not in n, "pending rules are not in the deployable bundle")
check("bad;sig" not in n, "a rule with an unsafe signature is left out")
s = db.sigma_text(rules)
check(s.count("title: BearTrap learned") == 2 and "cs-uri|re: '(?i)(union.+select|1=1)'" in s, "one Sigma detection per live rule, signature quoted")
check("---" in s and "level: high" in s, "Sigma documents are separated")
check(db.sigma_text([]).startswith("# (no rules"), "empty bundle says so")

print("== Watchlist")
w = db.watchlist([
    {"placement": "ssh", "secret": "FinC0re_Pr0d#2025", "hit_ip": "93.184.216.34", "hit_at": "t"},
    {"placement": "ssh", "secret": "x", "hit_ip": "10.0.0.5", "hit_at": "t"},
    {"placement": "ssh", "secret": "y", "hit_ip": "not-an-ip", "hit_at": "t"},
])
check(w["credentials"][0]["sha256"] == hashlib.sha256(b"FinC0re_Pr0d#2025").hexdigest(), "passwords are listed as SHA-256")
check("FinC0re_Pr0d#2025" not in str(w), "clear-text password never appears")
check(w["block_candidates"] == ["93.184.216.34"], "private and invalid addresses are never block candidates", str(w["block_candidates"]))

print("== Checklist")
c = db.checklist(["SQLI", "SQLI", "REVERSE_SHELL"])
check(any("parameterised" in x for x in c) and any("outbound" in x for x in c), "items match the observed attacks")
check(len(c) == len(set(c)), "no duplicate items")
check(any("sample" in x or "default" in x for x in db.checklist([])), "no attacks seen: default hardening still offered")

print("== Build")
b = db.build(rules, [])
check(b["rules_included"] == 2 and set(b) >= {"nginx", "sigma", "watchlist", "checklist"}, "bundle has all four parts")

print("== STIX, CSV, rate limit")
import json  # noqa: E402
import re  # noqa: E402
import uuid  # noqa: E402

burned = [{"placement": "ssh", "secret": "x", "hit_ip": "93.184.216.34", "hit_at": "t"}, {"placement": "ssh", "secret": "y", "hit_ip": "10.0.0.5", "hit_at": "t"}]
st = json.loads(db.stix_text([dict(r, applied_at="2026-11-30T10:00:00+00:00") for r in rules], burned))
objs = st["objects"]
check(st["type"] == "bundle" and st["id"].startswith("bundle--") and uuid.UUID(st["id"][8:]).version == 5, "STIX bundle has a uuid5 id")
check(len(objs) == 3, "one indicator per applied rule plus one per public block candidate", str(len(objs)))
check(all(o["type"] == "indicator" and o["spec_version"] == "2.1" and uuid.UUID(o["id"][11:]).version == 5 for o in objs), "indicators carry valid ids")
check(all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", o[k]) for o in objs for k in ("created", "modified", "valid_from")), "timestamps are STIX format")
check(any(o["pattern"] == "[url:value MATCHES '(?i)(union.+select|1=1)']" for o in objs), "rule pattern uses url:value MATCHES", str([o["pattern"] for o in objs]))
check(any(o["pattern"] == "[ipv4-addr:value = '93.184.216.34']" for o in objs) and "10.0.0.5" not in json.dumps(st), "public address listed, private never")
check("bad;sig" not in json.dumps(st) and "%3cscript" not in json.dumps(st), "unsafe and non-applied rules are left out")
check(json.loads(db.stix_text(rules, burned))["objects"][0]["id"] == json.loads(db.stix_text(rules, burned))["objects"][0]["id"], "ids are stable across runs")
check(db._stix_str("a'b\\c") == "a\\'b\\\\c", "quotes and backslashes are escaped in patterns")
check(json.loads(db.stix_text([], []))["objects"] == [], "empty bundle is valid")
cv = db.csv_text(rules).splitlines()
check(cv[0] == "rule_id,attack,status,signature,nginx_rule" and len(cv) == 3, "CSV has a header and one row per applied rule", str(cv))
check(db._csv_cell("=cmd|x") == "'=cmd|x", "CSV cells cannot start a formula")
rl = db.rate_limit_text()
check("limit_req_zone $binary_remote_addr zone=beartrap_login:10m rate=5r/m;" in rl and "location = /api/v1/auth/login" in rl and "limit_req zone=beartrap_login burst=5" in rl, "rate-limit snippet", rl)
try:
    db.rate_limit_text("/x; evil", "5r/m")
    check(False, "unsafe login path is refused")
except ValueError:
    check(True, "unsafe login path is refused")
b2 = db.build(rules, burned)
check({"stix", "csv", "ratelimit"} <= set(b2), "build() includes the new exports")

print(f"\nRESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
