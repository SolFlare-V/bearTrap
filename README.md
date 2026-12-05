# BearTrap – The Living Hacker Trap

> Problem statement **PS-CYB-03** · Team Union · Clash of Commits

BearTrap is a **self-contained honeypot that fights back**. It exposes a fake finance-company portal and a fake Linux
server (`prod-fin-srv-01`). An attacker who "breaks in" lands in a terminal that feels real, while everything they do is
watched live by the defender. **Nothing the attacker types is ever executed**: the shell is a simulation.

## Problem statement coverage (PS-CYB-03)

Every requirement in the statement maps to one feature, one place in the code and one check. The suggested stack
(isolated containers, deception / honeypots, canary tokens) is exactly what is used.

| PS requirement | Where it is met | How it is checked |
|---|---|---|
| Convincing fake systems: an exposed admin login and a tempting database link | Fake admin portal at `/admin` with a fake database-admin link, and a web terminal on `prod-fin-srv-01` (`frontend/src/portal`) | `scripts/tests/phase3_fs_seed_check.py`, `tools/attacker_sim.py` |
| Responds like a real server | Virtual shell with a cache-then-LLM Dungeon Master and a per-session world (`backend/middleware/dungeon_master.py`, `shellcore.py`, `vfs.py`) | `phase3_shell_unit.py`, `phase3_shell_fuzz.py`, `phase3_llm_unit.py` |
| 100% sealed | Attacker input is never executed; decoy container has no network, a read-only filesystem and no capabilities (`docker-compose.yml`) | `phase3_ghost_unit.py`, no-exec check in CI |
| Wastes their time safely | Tarpit with depth-scaled latency on heavy commands only (`backend/middleware/tarpit.py`) | `phase4_unit.py` |
| Records every move and replays every command | `events` table plus session replay timeline and terminal mirror on the dashboard | `ui_session_story.test.mjs`, `ui_case_story.test.mjs` |
| Tracks a bait file they downloaded | Canary tokens in bait files and a fake credential that alerts when used (`backend/middleware/canaries.py`) | `phase4_unit.py` |
| Live dashboard alerts the defender instantly | WebSocket live feed, canary alert banner and attacker dossier (`backend/ws_manager.py`, `frontend/src/dashboard`) | `ui_dashboard_state.test.mjs` |
| One-click block rule for the real firewall | Auto-Vaccination drafts an Nginx rule, an IP deny and a copyable `iptables` line that the defender approves (`backend/middleware/vaccinator.py`) | `phase4_unit.py` |

The Overview, session story and guided demo further down are views over the same recorded events. They exist to make
the live alert, replay and block-rule flow easy to read and to demonstrate; they add no new attack surface.

## Chosen vertical, approach and assumptions

**Vertical:** Cybersecurity, PS-CYB-03 "Build a Living Hacker Trap (Smart Decoy System)". The persona is a security
defender who wants an active trap instead of a passive lock.

**Approach and logic.** Every attacker input goes through the same decision pipeline, and each step uses the context
of that visitor (who they are, how deep they are, what they touched):

1. **Profile**: classify the visitor as bot, human or unknown from timing and behaviour (at least 5 events needed, otherwise unknown).
2. **Detect**: map the input to an attack type and MITRE technique, and draft a block rule if it is malicious.
3. **Tarpit**: score the command (light, medium, heavy) and the attacker's depth; only heavy commands are slowed, more the deeper they are.
4. **Answer**: use the cached answer if this session has seen the command, otherwise the shell engine or the LLM, and remember the answer so the world stays consistent.
5. **Log**: store the event, push it to the dashboard over WebSocket, and raise an alert if a canary was touched.

**How it works end to end:** attacker hits the fake portal, signs in, opens the web terminal and explores a simulated
server. The defender watches it live, replays it, and approves a one-click Nginx / iptables rule that blocks them.

**Assumptions**
- Single-host demo run with Docker Compose; the dashboard is for localhost use and protected by a token.
- Attacker input is never executed; the shell is a simulation, so no real command can reach the host.
- An LLM (local Ollama, Gemini as fallback) is optional: common commands are answered without it.
- Block rules are drafted and applied only after a human approves them, to avoid blocking real users by mistake.
- Documentation-range IPs (192.0.2.x, 198.51.100.x, 203.0.113.x) are used for the guided demo so no real address is ever blocked.

## What it does

| Idea | How it works |
|---|---|
| **Fake target** | A fake admin login and internal console, plus a web SSH terminal (xterm.js) backed by a virtual Ubuntu 22.04 server (about 7,600 files and directories). |
| **AI Dungeon Master** | A virtual shell (about 70 commands) answers from a read-only file tree. Anything it does not know is invented by an LLM and then **remembered**, so the same command always gives the same answer. |
| **Living world** | Each attacker gets a persistent, writable overlay keyed to their session. A backdoor user or file they create is still there when they come back. |
| **Tarpit (M2)** | Commands are classed LIGHT / MEDIUM / HEAVY. Heavy ones slow down more as the attacker goes deeper, with occasional "bad moments". The defender sees events instantly; only the attacker waits. |
| **Milestones and depth** | Finding backups, credentials, persistence, privilege escalation and so on scores points and builds a depth score. |
| **Bait chain** | `.env.bak` (root only) → `sudo -l` → `sudo cat` → database credentials → a fake `psql` session → root via password reuse. |
| **Ghost Admin** | A hardened decoy container with **no network** writes believable logs and process lists into a read-only volume. |
| **Live defender dashboard** | A separate dashboard (localhost only, token login) shows sessions and every command as it happens. |
| **Defender Overview** | A mission-control tab: threat level with a one-line reason, four headline numbers (live attackers, time wasted, commands wasted, blocks), a live attack map that shows how far each attacker has got along the bait chain, and the latest activity. |
| **Session story** | One sentence per attacker: what they seem to want (recon, credential theft, foothold), a 0-100 risk score, and the likely next step. Built only from events the dashboard already holds. |
| **Terminal mirror and vaccination timeline** | The defender sees exactly what the attacker sees in the fake terminal, and each drafted Nginx rule shows detected, drafted, approved and enforced. |
| **Guided demo** | Three scripted attackers (bot, human, scanner) run against the trap from documentation-range IPs so the whole flow can be shown on demand. Nothing is executed and only a signed-in defender can start it. |
| **Believable errors and decoy routes** | Unknown URLs return a real 404. Lures such as `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin`, `/backup.zip` and `/robots.txt` are served by the decoy and tagged with MITRE ids. |
| **Seeded SQL engine** | The fake `psql` answers `SELECT`, `JOIN` and `GROUP BY` from one consistent FinCore data set, with PostgreSQL-style errors. The LLM is only a fallback. |
| **Honest attacker classifier** | Bot, human or unknown comes from timing and behaviour rules, shown with the reason. Human operators using tools are labelled as such. These are heuristics, not certainty. |
| **Model safety** | The language model gets no tools, files or network. Input rules and an output guard run around it, secrets are scrubbed from prompts, calls are capped per client, per minute and per day, and prompt-injection text from attackers gets an ordinary shell error. Red-team cases are in `scripts/tests/llm_guard_unit.py`. |
| **Auto-vaccination with guardrails** | A recognised attack drafts an Nginx rule that the gateway applies by itself only after it passes the Nginx safety grammar, a normal-traffic test and an hourly cap. Each automatic rule expires (and is renewed if the attack returns), can be undone in one click, and can be paused with a global switch. Every action is in an audit log. Rules a defender approves by hand never expire on their own. |
| **Defence bundle** | The dashboard exports what the trap learned for real servers: Nginx rules, Sigma detections, a burned-credential watchlist (SHA-256 only) and a hardening checklist. These are text files for a person to review; nothing is deployed from the dashboard. |
| **Safe by design** | Decoy container: no network, read-only filesystem, no capabilities. Database not published. Per-IP rate limits and security headers on the gateway. |

### From attack to defence

What the trap sees, what it does to keep the attacker busy, and what a real server should do about it.

| Attack seen | What the trap does | Defence produced |
|---|---|---|
| SQL injection (`union select`, `1=1`) | The fake login "works"; the fake `psql` answers from seeded data | Nginx rule (auto-applied after the normal-traffic test), Sigma detection, "use prepared statements" checklist items |
| Script injection (XSS) | Logged and tagged; decoy pages stay inert | Nginx rule, Sigma detection, CSP and cookie-flag checklist items |
| Path traversal and file probes (`../`, `/etc/passwd`, `/.env`, `/.git/config`) | Decoy routes return believable files carrying canaries | Nginx rule, checklist: no secrets under the web root |
| Reverse shell and remote execution attempts | The fake shell answers; nothing runs | Nginx rule, checklist: block outbound traffic, no shell from web processes |
| Credential reuse (the planted database password) | The login "succeeds" in the fake world; honeytoken trace shows where it was used | Burned-credential watchlist (SHA-256), rotate-the-real-account advice |
| Automated AI agents | A hidden instruction in a bait file reveals agents that obey it; **AI agent suspected** is shown | The finding is shown on the dashboard; no rule is drafted from it |
| Attempts to steer our own AI | Stopped before the model; the attacker sees a normal shell error | **Model probe blocked** counter and a redacted record |

### Status

| Phase | Scope | State |
|---|---|---|
| 1 Foundation | Docker Compose, Postgres, Nginx, FastAPI, hardened decoy | Done |
| 2 Surfaces and logging | Fake portal, web terminal, live dashboard feed | Done |
| 3 Deception | Dungeon Master shell, tarpit, milestones, world, Ghost Admin, Ollama and Gemini | Done |
| 4 Intelligence and defence | Attacker profiling, MITRE mapping, canaries, Nginx "vaccination" rules | Done |
| 5 Dashboard polish | Dossier, replay, vaccine panel, canary alerts, metrics, defender actions | Done |
| 6 Hardening and demo | Attacker simulator (`tools/attacker_sim.py`), verification suites, final checks | Done |
| 7 Defender experience and hardening | Overview and attack map, session story, terminal mirror, guided demo, accessibility pass, CSP and cookie hardening, lint and CI | Done |

Known limits: the language model needs Ollama (and optionally a Gemini key); without them the shell falls back to cached and rule-based answers. Auto-applied rules protect the gateway that runs BearTrap; applying them to other servers is a manual step using the defence bundle. Attacker classification and the guard's catch rate are measured on our own test cases, not on a public benchmark. The saved red-team run is in [docs/red-team-run.txt](docs/red-team-run.txt) (held-out catch rate 80% on 15 phrases; the misses are listed).

Not built yet: a split-screen presentation view, animated attack-graph transitions, STIX export, a behavioural fingerprint, and a hosted offline-model bundle. The Modern Cyber font is intentionally not used (personal-use licence).

Full plan: [docs/FINAL_PLAN.md](docs/FINAL_PLAN.md) · Build log: [progress/progress.md](progress/progress.md)

## Architecture

```
 Attacker ──► :8080 ┐                         ┌──► Postgres (internal only)
                    ├─► Nginx gateway ─► FastAPI engine ──► Ollama (llama3.2:1b, primary)
 Defender ──► :8081 ┘   (rate limits,     (Dungeon Master)  └─► Gemini (automatic fallback)
 (127.0.0.1 only)        auth, headers)         │
                                                └─► read-only volume ◄── Decoy "Ghost Admin" (no network)
```

Services: `postgres`, `backend`, `nginx`, `nginx-reloader`, `decoy`, `ollama`, plus one-shot `init-perms` and `ollama-init`
(downloads the model on first start).

## Prerequisites

| Requirement | Why | Notes |
|---|---|---|
| Windows 10/11 (64-bit) | Host OS | Virtualization enabled in BIOS |
| WSL 2 | Docker backend and script runner | Installed in step 1 |
| Docker Desktop **or** Docker Engine inside WSL | Runs every service | See step 2 |
| About 8 GB free RAM, 10 GB free disk | Containers and the 2 GB model | 16 GB RAM recommended |
| Gemini API key (free) | LLM fallback | Optional but recommended |
| NVIDIA GPU (optional) | Makes the local model fast | Without it, the CPU is slow and Gemini answers instead |

You do **not** need to install Python, Node or Ollama on Windows. They all run inside containers.

## Installation (Windows)

Run these in **PowerShell** (right-click → Run as administrator where noted).

### 1. Install WSL 2 (administrator PowerShell)

```powershell
wsl --install -d Ubuntu
wsl --set-default-version 2
```

Restart when asked, then open **Ubuntu** once to create a Linux username and password. Check:

```powershell
wsl -l -v      # Ubuntu should show VERSION 2
```

### 2. Install Docker

**Option A: Docker Desktop (easiest)**

```powershell
winget install -e --id Docker.DockerDesktop
```

Start Docker Desktop, then in Settings → General tick **Use the WSL 2 based engine**. Check:

```powershell
docker --version
docker compose version
```

**Option B: Docker Engine inside WSL (no Docker Desktop)**: this is how the project was developed. Open Ubuntu and run:

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER
# close and reopen the Ubuntu window, then:
docker compose version
```

In this option, run every `docker` command in the Ubuntu terminal (WSL), not PowerShell.

### 3. Ollama (the local AI model)

Nothing to install: Ollama runs as the `ollama` container and the first `docker compose up` downloads `llama3.2:1b`
(about 2 GB). If you also want Ollama on Windows for experiments, `winget install -e --id Ollama.Ollama`, but BearTrap does not use it.

### 4. Gemini API key (fallback LLM)

1. Open <https://aistudio.google.com/apikey> and create a key.
2. Keep it secret. It goes only in `.env` (git-ignored) in the next section. Never paste it in code, chat or commits.

### 5. Optional: NVIDIA GPU for Ollama

1. Install the latest NVIDIA Windows driver (GeForce Game Ready or Studio). It provides GPU access to WSL; do **not** install a Linux driver in WSL.
2. Docker Desktop users: GPU support works out of the box.
   Docker Engine in WSL users: install the toolkit in Ubuntu:

   ```bash
   curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey | sudo gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
   curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' | sudo tee /etc/apt/sources.list.d/nvidia-container-toolkit.list
   sudo apt-get update && sudo apt-get install -y nvidia-container-toolkit
   sudo nvidia-ctk runtime configure --runtime=docker
   sudo service docker restart
   ```
3. Enable it in `.env` (see below) by uncommenting the `COMPOSE_FILE` line.

## Run the project

### 1. Get the code and create `.env`

```powershell
cd D:\Projects\VIT
copy .env.example .env
notepad .env
```

Edit `.env`:

| Variable | What to set |
|---|---|
| `DASH_TOKEN` | A long random string. This is the password for the defender dashboard. |
| `COOKIE_SECRET` | Another long random string. |
| `GEMINI_API_KEY` | Your Gemini key (leave empty to run without the fallback). |
| `COMPOSE_FILE` | Uncomment `COMPOSE_FILE=docker-compose.yml:docker-compose.gpu.yml` only if you did step 5 (GPU). On Windows with Docker Desktop, use `;` instead of `:` between the files. |

Generate random values in PowerShell:

```powershell
-join ((48..57 + 97..102) | Get-Random -Count 48 | ForEach-Object { [char]$_ })
```

Use the same command to generate `POSTGRES_PASSWORD` and `APP_DB_PASSWORD` (two different values). The database is never published to the host.

**Shortcut for a demo:** `powershell -ExecutionPolicy Bypass -File .\demo.ps1` starts the stack, waits until it answers and prints the addresses. The five-minute walkthrough is in [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md). Sessions from documentation-range addresses are the guided demo's, are labelled **Simulated**, and can be removed with Overview > Guided demo > Clear demo data.

### 2. Start everything

```powershell
docker compose up -d --build
```

The first run builds the images and downloads the model, which takes several minutes. Watch progress with:

```powershell
docker compose ps
docker compose logs -f ollama-init     # model download; Ctrl+C to leave
```

Wait until `postgres`, `backend`, `nginx`, `decoy` and `ollama` show `healthy`.

> If you use Docker Engine inside WSL, run the same commands from the Ubuntu terminal: `cd /mnt/d/Projects/VIT`.
> WSL stops its engine when no terminal is open, so keep an Ubuntu window open while demoing.

### 3. Open it

| What | URL | Login |
|---|---|---|
| Attacker portal (the trap) | <http://localhost:8080> | Any wrong login fails. Try `admin` / `admin123`, or a SQL injection such as `admin' OR '1'='1`. Then choose **Open Web SSH Terminal**. |
| Defender dashboard | <http://localhost:8081> | Paste the `DASH_TOKEN` from `.env`. |

Open both side by side: type commands in the terminal and watch them appear on the dashboard instantly.

Try this in the fake terminal: `ls -la` · `cat /opt/backups/.env.bak` (denied) · `sudo -l` · `sudo cat /opt/backups/.env.bak` · `psql -h staging-db -U svc_payroll fincore_prod`

### 4. Check that the AI is working

```powershell
curl.exe -s http://localhost:8081/api/health        # needs the dashboard cookie; easier to look at the dashboard
docker compose exec ollama ollama list              # llama3.2:1b should be listed
docker compose exec ollama ollama ps                # PROCESSOR column shows GPU or CPU
```

### 5. Stop, restart, reset

```powershell
docker compose stop                 # stop, keep all data
docker compose up -d                # start again
docker compose down                 # remove containers, keep data and the model
docker compose down -v              # remove everything, including the database and the downloaded model
```

## Run the tests

The test scripts are bash scripts, so run them through WSL (from PowerShell use `wsl`, or in the Ubuntu terminal directly):

```powershell
wsl -d Ubuntu -- bash -c "cd /mnt/d/Projects/VIT && bash scripts/verify_phase1.sh"
wsl -d Ubuntu -- bash -c "cd /mnt/d/Projects/VIT && bash scripts/verify_phase2.sh"
wsl -d Ubuntu -- bash -c "cd /mnt/d/Projects/VIT && bash scripts/verify_phase2_hardening.sh"
wsl -d Ubuntu -- bash -c "cd /mnt/d/Projects/VIT && bash scripts/verify_phase3.sh"
wsl -d Ubuntu -- bash -c "cd /mnt/d/Projects/VIT && bash scripts/verify_browser.sh"
```

| Script | Covers | Last result |
|---|---|---|
| `verify_phase1.sh` | Stack, isolation, schema | 56/56 |
| `verify_phase2.sh` | Portal, terminal, live feed | 10/10 |
| `verify_phase2_hardening.sh` | Auth, rate limits, headers | 50/50 |
| `verify_phase3.sh` | Shell engine, LLM adapter, fallback, real Gemini and Ollama | all pass (live 60/60) |
| `verify_phase4.sh` | Profiler, MITRE mapping, FILE/URL/CREDENTIAL canaries, Nginx vaccination | unit 30/30, live 30/30 |
| `verify_phase5.sh` | Dossier, replay, metrics, breadcrumbs, end-session, block, defender auth | live 16/16 |
| `verify_phase6.sh` | Containment guard, decoy sealing, `attacker_sim.py` (bot + human) | all pass |
| `verify_browser.sh` | Real Chromium (Playwright) driving the portal and dashboard | 22/22 |

`verify_phase3.sh` sends real requests to Gemini, so it needs `GEMINI_API_KEY` in `.env`. Gemini can briefly return
`503` when overloaded; re-run if that happens.

## Troubleshooting

| Problem | Fix |
|---|---|
| `docker` is not recognised | Start Docker Desktop, or use the Ubuntu terminal for Docker Engine in WSL. |
| First start is very slow | The 2 GB model is downloading. Check `docker compose logs ollama-init`. |
| Terminal replies are slow | Ollama on CPU needs about 10 s. The Gemini fallback usually answers; use a GPU or set `LLM_PROVIDER=gemini`. |
| Port 8080 or 8081 already in use | Change `PUBLIC_PORT` or `DASHBOARD_PORT` in `.env`, then `docker compose up -d`. |
| Dashboard rejects the token | Use the exact `DASH_TOKEN` from `.env`; after changing it run `docker compose up -d`. |
| Everything restarted by itself (WSL) | WSL idles out when no terminal is open. Keep an Ubuntu window open. |
| Docker image downloads fail with a DNS error | Retry; it is a transient network error. |

## Real server and honeynet routing

**Two separate controls protect the real server, and a person approves both.**
(1) *Routing*: a specific address is sent to the honeynet only after a person approves it (panel "Real server routing").
(2) *Vaccination rules*: each learned attack rule is created twice, once for the honeynet (auto-applied after the usual
guards) and once with target `real`. The real copy is never auto-applied. It waits in Defence activity as "Real server:
needs a person's approval"; **Approve** sends it to the Fincore gateway (`fincore_rules.conf`, same safety grammar,
re-checked by the `fincore-reloader` sidecar and `nginx -t`), and **Undo** removes it. Approved real rules never load into
the honeynet gateway.

Beside the honeypot, the stack ships a small REAL service, **Fincore Enterprise** (`fincore/`: login with scrypt-hashed
passwords, accounts, transactions, its own Postgres). Real users use it at `http://localhost:8082` (`FINCORE_PORT`).
That port is a gateway (`fincore-gateway`, Nginx). It proxies to Fincore, and proxies the same URL (no redirect, no
extra header) to the honeynet portal on `nginx:8080` for:

- an address on the approved hostile list (`fincore_hostile.conf`, sticky by client address),
- a request to a bait path no real user touches (`/.env`, `/.git/...`, `/wp-login.php`, `/phpmyadmin`, `/backup.zip`, `/server-status`, ...),
- a request with a known attack signature or a scanner User-Agent. These two move only that one request.

How an address gets on the list: the engine adds it when a **honeytoken** is used (planted credential, canary beacon), or a
defender adds it through `POST /api/fincore/hostile` (sources `bait_path` or `honeytoken` only). Entries start **pending**;
a logged-in defender approves them in the dashboard (Vaccines tab, "Real server routing") or by `POST /api/fincore/hostile/{ip}/approve`.
`FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE=true` auto-approves only those two zero-false-positive signals (default `false`).
Entries expire (approved after `FINCORE_HOSTILE_TTL_S`, default 6 h; pending after 24 h) and **Remove** sends the address
straight back to the real server. Private, loopback, link-local, CGNAT, multicast and reserved addresses are never accepted,
by the engine or by the sidecar. The list reaches the gateway the same way vaccine rules reach the portal: the engine writes a
candidate to a shared volume and `fincore-reloader` (no network, no capabilities) checks it against a strict grammar, runs `nginx -t`
and reloads.

Isolation: Fincore and its database sit on internal Docker networks the honeynet is not on; the honeytrap database, roles and
secrets are not shared. The gateway is the only component on both sides, and it only proxies.

Assumptions, stated honestly:

- Honeynet nodes are **emulated** (a language-model shell and fake services); there is no real second server behind them.
- Routing is by **high-confidence signals only**. Anything weaker (scanner-looking traffic, a single odd request) is never put on
  the list. A signature or bait hit sends that one request to the honeynet, never later requests.
- There is **no hack-back**: nothing is ever sent to an attacker's machine, and the honeynet never reaches Fincore.
- The gateway can only recognise a client by the address it sees. Behind Docker Desktop's NAT, or a load balancer that does not preserve
  the client address, every visitor may look like a private address; those are never routed, so only per-request triggers work there.
- The honeynet portal records the address it receives from its own Nginx, which is the gateway for proxied requests, unless
  the portal Nginx is told to trust the gateway's `X-Fincore-Client` header.

## Project layout

```
backend/            FastAPI engine: Dungeon Master shell, tarpit, LLM router, database
fincore/            Real "Fincore Enterprise" demo service, its database schema and the routing gateway
decoy-container/    Ghost Admin (no-network decoy) and its image
frontend/           React + Vite + Tailwind: attacker portal and defender dashboard (built inside the nginx image)
nginx/              Gateway config, rate limits, vaccination sidecar
db/                 PostgreSQL schema
scripts/            Verification suites and browser test
tools/              Seed file-system builder
docs/               FINAL_PLAN.md and original problem material
progress/           Running build log
```

## Security notes

- This is a deception tool: **run it only on machines and networks you own or are authorised to use.**
- Attacker input is never executed. The decoy container has no network, a read-only root and no capabilities.
- Keep `.env` private. The Gemini key and `DASH_TOKEN` must never be committed. `.env` is git-ignored.
- Set `POSTGRES_PASSWORD` and `APP_DB_PASSWORD` to two different random values (`openssl rand -hex 16`). Compose refuses to start if either is missing.
- Responses carry a strict Content-Security-Policy (the one inline theme script is pinned by hash), Permissions-Policy, COOP and CORP. Cookies are HttpOnly and SameSite, and `Secure` over HTTPS (`COOKIE_SECURE=true`).
- See [SECURITY.md](SECURITY.md) for the full list of design rules and how to report a problem.

## Code quality

- Backend: `ruff check .` (config in `pyproject.toml`: bugs, security, imports, simplifications). Frontend: `cd frontend && npm run lint`.
- CI (`.github/workflows/ci.yml`) runs lint, `pip-audit` and `npm audit`, the unit tests, the no-exec check, the CSP hash check and a production build on every push and pull request.
- Pure UI logic lives in `frontend/src/lib/` and is tested with plain Node (`node scripts/tests/ui_*.test.mjs`).

## Credits

Ideas and data adapted from open-source honeypot projects (Cowrie, DECEIVE, SuckerPot, OpenCanary). See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for licences and attribution.
..