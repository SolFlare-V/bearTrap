"""Defence bundle: turn what the trap learned into rules a real server can use.

Pure functions, no database, no network. Every output is text for a person (or a config-management tool) to review and
deploy; nothing here ever changes a live server. Attacker text never reaches an output: Nginx and Sigma lines are built only
from rules that already passed the vaccinator's safety grammar, and credentials are listed by hash.

Outputs:
* Nginx rules (the same lines the gateway enforces), ready to paste into a server block;
* Sigma detections (one per rule) for a SIEM that reads web-server logs;
* a burned-credential watchlist (honeytoken credentials an attacker really used, as SHA-256) with the attacker address;
* a hardening checklist for the weaknesses the observed attacks aim at.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

# What to fix on a real server, by attack class. Short, concrete, and tied to the attack the trap actually saw.
HARDENING: dict[str, list[str]] = {
    "SQLI": [
        "Use parameterised queries / prepared statements everywhere; never build SQL from request text.",
        "Give the web application's database account only the rights it needs (no DDL, no file or admin rights).",
        "Return one generic error page; never show database errors to visitors.",
    ],
    "XSS": [
        "Encode output for the page context (HTML, attribute, JavaScript) and set a strict Content-Security-Policy.",
        "Mark session cookies HttpOnly, Secure and SameSite.",
    ],
    "PATH_TRAVERSAL": [
        "Resolve file paths and reject any that leave the allowed directory; serve files by id, not by path.",
        "Run the service as an unprivileged user with read access only to what it serves.",
    ],
    "REVERSE_SHELL": [
        "Block outbound connections from servers by default; allow only the destinations each service needs.",
        "Do not pass request text to a shell or to `eval`; use argument lists, not command strings.",
        "Alert on shells started by a web or application process.",
    ],
    "RCE": [
        "Do not pass request text to a shell, `eval` or a template engine; use argument lists and allow-lists.",
        "Run services in containers or sandboxes with no spare tools (curl, wget, nc) installed.",
    ],
    "CRED_STUFFING": [
        "Rate-limit and lock out repeated sign-in failures; require a second factor for admin accounts.",
        "Check new passwords against known breached passwords and retire default accounts.",
    ],
    "DEFAULT": [
        "Keep software patched and remove default or sample accounts and files.",
        "Send web-server and authentication logs to a central place and alert on repeated 4xx/5xx bursts.",
    ],
}
GENERAL = [
    "Never keep backups, `.env` files or credentials under the web root (the trap's bait files show what attackers look for first).",
    "Rotate every credential an attacker could have seen, and alert when a decoy credential is used.",
]

_SAFE_SIG = re.compile(r"^[A-Za-z0-9_%.+=\-/:;()|<>\\ ]{1,200}$")


def _yaml_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only rules a gateway is actually enforcing (applied) belong in a deployable bundle."""
    return [r for r in rules if r.get("status") == "APPLIED" and _SAFE_SIG.match(str(r.get("signature") or ""))]


def nginx_text(rules: list[dict[str, Any]]) -> str:
    live = _rules(rules)
    lines = [
        "# BearTrap: gateway rules learned from attacks on the trap. Review, then paste inside a `server { }` block.",
        "# Each rule refuses a request whose URI matches the learned signature. Test with `nginx -t` before reload.",
    ]
    if not live:
        lines.append("# (no rules are enforced yet)")
    for r in live:
        lines.append(f"# rule #{r['id']} {r['attack']}")
        lines.append(str(r["nginx_rule"]))
    return "\n".join(lines) + "\n"


def sigma_text(rules: list[dict[str, Any]]) -> str:
    live = _rules(rules)
    if not live:
        return "# (no rules are enforced yet)\n"
    docs = []
    for r in live:
        attack = str(r["attack"])
        docs.append(
            "\n".join(
                [
                    f"title: BearTrap learned {attack} request (rule {r['id']})",
                    f"id: beartrap-rule-{r['id']}",
                    "status: experimental",
                    "description: Request URI matching a pattern seen in an attack on the BearTrap decoy.",
                    "logsource:",
                    "  category: webserver",
                    "detection:",
                    "  selection:",
                    f"    cs-uri|re: {_yaml_quote('(?i)' + str(r['signature']))}",
                    "  condition: selection",
                    "falsepositives:",
                    "  - A normal request that happens to contain the pattern; review before blocking.",
                    "level: high",
                    "tags:",
                    f"  - attack.{ 'initial_access' if attack in ('SQLI', 'XSS', 'PATH_TRAVERSAL') else 'execution'}",
                ]
            )
        )
    return "\n---\n".join(docs) + "\n"


def watchlist(burned: list[dict[str, Any]]) -> dict[str, Any]:
    """Honeytoken credentials an attacker used. Passwords are listed only as SHA-256, never in clear."""
    creds, ips = [], []
    for row in burned:
        secret = str(row.get("secret") or "")
        entry = {
            "label": row.get("placement") or row.get("filename") or "credential",
            "sha256": hashlib.sha256(secret.encode()).hexdigest() if secret else None,
            "used_at": row.get("hit_at"),
            "from_ip": row.get("hit_ip"),
        }
        creds.append(entry)
        ip = str(row.get("hit_ip") or "")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local:  # never recommend blocking an internal address
            continue
        if ip not in ips:
            ips.append(ip)
    return {
        "credentials": creds,
        "block_candidates": ips,
        "note": "Any real account that shares one of these passwords is compromised. Rotate it. Public addresses are candidates, not proof of the attacker's identity.",
    }


def checklist(attacks: list[str]) -> list[str]:
    items: list[str] = []
    for attack in dict.fromkeys(attacks):
        for line in HARDENING.get(attack, []):
            if line not in items:
                items.append(line)
    if not items:
        items.extend(HARDENING["DEFAULT"])
    items.extend(g for g in GENERAL if g not in items)
    return items


def build(rules: list[dict[str, Any]], burned: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [str(r["attack"]) for r in rules if r.get("status") in ("APPLIED", "PENDING")]
    return {
        "nginx": nginx_text(rules),
        "sigma": sigma_text(rules),
        "watchlist": watchlist(burned),
        "checklist": checklist(attacks),
        "rules_included": len(_rules(rules)),
    }
