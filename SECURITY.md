# Security policy

BearTrap is a honeypot: the attacker-facing side is meant to be probed. This file covers the parts that must stay safe.

## Reporting a vulnerability
Open a private security advisory on the GitHub repository, or email the maintainers listed in the repo. Please do not file public issues for security problems. We aim to reply within 3 working days.

## Design rules (checked in CI)
- **Nothing the attacker types is ever executed.** The engine contains no process-spawning or dynamic-execution calls; `scripts/check_no_exec.sh` enforces this.
- **The decoy has no network** (`network_mode: none`) and talks to the engine only through a read-only volume.
- **The defender dashboard is localhost-only** (127.0.0.1:8081), needs `DASH_TOKEN` (fails closed if unset), uses a signed HttpOnly SameSite=Strict cookie, and checks Host and Origin.
- **Containers are hardened:** non-root users, read-only root filesystems, all capabilities dropped, `no-new-privileges`, memory and process limits.
- **Responses carry strict headers:** Content-Security-Policy (inline script pinned by hash), Permissions-Policy, COOP, CORP, nosniff, frame deny, no-referrer.
- **Cookies:** HttpOnly, SameSite, and `Secure` when served over HTTPS or when `COOKIE_SECURE=true`.
- **Secrets** live in `.env` (git-ignored); `.env.example` holds placeholders only.
- **Demo mode** (`DEMO_MODE=true`) trusts an `X-Demo-Client-IP` header and must never be enabled on a public deployment.
- **The guided demo** runs only three fixed scripted personas from documentation-range IPs and is defender-authenticated.

## Dependencies
Dependabot watches pip, npm, Docker and GitHub Actions weekly. CI runs `pip-audit` and `npm audit`.
