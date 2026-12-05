"""Unit tests for the approved real-server rule channel (middleware/fincore_rules.py): pure text, no network."""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.join(ROOT, "backend") if os.path.isdir(os.path.join(ROOT, "backend")) else "/app"
sys.path.insert(0, BACKEND)

from middleware import fincore_rules as fr  # noqa: E402

passed = failed = 0


def check(cond: bool, msg: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {msg}")
    else:
        failed += 1
        print(f"  FAIL  {msg}  {detail[:300]}")


good = {"id": 1, "nginx_rule": 'if ($request_uri ~* "(union.+select|1=1)") { return 403; }'}
check(fr.render("abc-1", [good]).splitlines()[0] == "# id: abc-1", "first line carries the request id")
check('union.+select' in fr.render("abc-1", [good]), "an approved rule line is included")
check("deny 8.8.8.8;" not in fr.render("abc-1", [{"nginx_rule": "deny 8.8.8.8;"}]), "deny lines stay with the honeynet gateway")
for bad in ('if ($request_uri ~* "x") { return 200; }', 'if ($request_uri ~* "a;b") { return 403; }', 'return 301 http://evil;'):
    try:
        fr.render("abc-1", [{"nginx_rule": bad}])
        check(False, f"unsafe line refused: {bad}")
    except ValueError:
        check(True, f"unsafe line refused: {bad}")
try:
    fr.render("bad id!", [good])
    check(False, "bad request id refused")
except ValueError:
    check(True, "bad request id refused")
check(fr.render("x1", []).count("\n") == 2, "no rules gives a valid, empty list")
print(f"\nRESULT: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
