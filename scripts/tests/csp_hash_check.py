#!/usr/bin/env python3
"""Fails if the inline theme script in the dashboard index.html no longer matches the hash pinned in the nginx CSP.

Run from the repo root:  python scripts/tests/csp_hash_check.py
Checks the source file (the Vite build keeps inline classic scripts byte for byte).
"""
import base64
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
html = (ROOT / "frontend/src/dashboard/index.html").read_text(encoding="utf-8")
csp = (ROOT / "nginx/snippets/security_headers.conf").read_text(encoding="utf-8")

scripts = [m.group(1) for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)]
pinned = set(re.findall(r"'sha256-([A-Za-z0-9+/=]+)'", csp))
bad = 0
for body in scripts:
    digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
    ok = digest in pinned
    print(("ok   " if ok else "FAIL ") + f"inline script ({len(body)} chars) sha256-{digest}")
    bad += 0 if ok else 1
print(f"{len(scripts)} inline script(s), {bad} not pinned")
sys.exit(1 if bad else 0)
