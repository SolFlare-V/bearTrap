"""Fincore Enterprise: a small, real banking-style web app (login, accounts, transactions).

This is the REAL service. It is not part of the honeypot: own database, own credentials, own networks.
No secrets live in this repository; everything sensitive comes from environment variables.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import os
import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import date, timedelta
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from psycopg_pool import ConnectionPool

log = logging.getLogger("fincore")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

SESSION_COOKIE = "fincore_session"
SESSION_TTL_S = 30 * 60
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
MIN_SECRET_LEN = 16
PLACEHOLDERS = {"", "change_me", "changeme"}

# Demo users (documented in .env.example). Their password is FINCORE_DEMO_PASSWORD; nothing is hard-coded.
DEMO_USERS = (
    ("alice", "Alice Moreno"),
    ("bob", "Bob Okafor"),
)
DEMO_ACCOUNTS = (
    ("Everyday Checking", "4821", 184_237),
    ("High-Yield Savings", "9034", 1_250_000),
)
DEMO_TX = (
    ("Payroll - Fincore Payments", 320_000),
    ("Rent", -145_000),
    ("Grocery Market", -8_642),
    ("Coffee House", -475),
    ("Utility Company", -9_120),
    ("Transfer to savings", -50_000),
    ("Refund - Online Store", 3_299),
    ("Streaming service", -1_599),
)


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def usable_secret(value: str) -> bool:
    return len(value) >= MIN_SECRET_LEN and value.lower() not in PLACEHOLDERS


# ----------------------------------------------------------------------------- passwords

def hash_password(password: str, *, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N, SCRYPT_R, SCRYPT_P, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt, want = base64.b64decode(salt_b64), base64.b64decode(dk_b64)
        got = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(want))
        return hmac.compare_digest(got, want)
    except Exception:
        return False


# A dummy hash so unknown usernames cost the same time as wrong passwords.
_DUMMY_HASH = hash_password("not-a-real-password")


# ----------------------------------------------------------------------------- sessions (signed cookie)

def _sign(secret: str, payload: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_session(secret: str, user_id: int, *, now: float | None = None) -> str:
    exp = int((now if now is not None else time.time()) + SESSION_TTL_S)
    payload = f"{user_id}.{exp}"
    return f"{payload}.{_sign(secret, payload)}"


def read_session(secret: str, cookie: str | None, *, now: float | None = None) -> int | None:
    if not cookie or cookie.count(".") != 2:
        return None
    uid, exp, sig = cookie.split(".")
    if not hmac.compare_digest(sig, _sign(secret, f"{uid}.{exp}")):
        return None
    try:
        if int(exp) < (now if now is not None else time.time()):
            return None
        return int(uid)
    except ValueError:
        return None


def csrf_token(secret: str, cookie: str) -> str:
    return _sign(secret, "csrf:" + cookie)[:32]


# ----------------------------------------------------------------------------- login throttle

class Throttle:
    """At most 5 failed logins per client address and 5 per username in 5 minutes (in memory, per process)."""

    def __init__(self, max_fails: int = 5, window_s: float = 300.0) -> None:
        self.max_fails, self.window_s = max_fails, window_s
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        lst = [t for t in self._fails.get(key, []) if now - t < self.window_s]
        if lst:
            self._fails[key] = lst
        else:
            self._fails.pop(key, None)
        return lst

    def locked(self, *keys: str, now: float | None = None) -> bool:
        now = now if now is not None else time.monotonic()
        with self._lock:
            return any(len(self._recent(k, now)) >= self.max_fails for k in keys)

    def fail(self, *keys: str, now: float | None = None) -> None:
        now = now if now is not None else time.monotonic()
        with self._lock:
            for k in keys:
                self._recent(k, now)
                self._fails.setdefault(k, []).append(now)
            if len(self._fails) > 5000:
                self._fails.clear()

    def clear(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)


throttle = Throttle()

# ----------------------------------------------------------------------------- HTML

CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#14181f;--mut:#4a5565;--card:#fff;--line:#c9d0db;--acc:#0b5cad;--bad:#a30f1f}
@media (prefers-color-scheme:dark){:root{--bg:#10141b;--fg:#eef1f6;--mut:#aab4c3;--card:#171c25;--line:#343d4d;--acc:#7db8ff;--bad:#ff8a95}}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;justify-content:space-between;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--card)}
header strong{font-size:1.1rem}main{max-width:760px;margin:0 auto;padding:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin:0 0 16px}
label{display:block;font-weight:600;margin:12px 0 4px}input{width:100%;padding:10px;border:1px solid var(--line);border-radius:6px;font:inherit;background:var(--bg);color:var(--fg)}
button{display:inline-block;margin-top:16px;padding:10px 18px;border:0;border-radius:6px;background:var(--acc);color:var(--bg);font:inherit;font-weight:600;cursor:pointer}
a{color:var(--acc)}:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line)}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.err{color:var(--bad);font-weight:600}.mut{color:var(--mut)}h1{font-size:1.5rem;margin:0 0 12px}h2{font-size:1.15rem;margin:0 0 8px}
.skip{position:absolute;left:-999px}.skip:focus{left:8px;top:8px;background:var(--card);padding:6px}
.out{margin:0 0 0 12px}
"""


def money(cents: int, cur: str = "USD") -> str:
    sign = "-" if cents < 0 else ""
    return f"{sign}{abs(cents) // 100:,}.{abs(cents) % 100:02d} {cur}"


def page(title: str, body: str, *, user: str | None = None, token: str = "", status: int = 200) -> HTMLResponse:
    nav = ""
    if user:
        nav = (f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{html.escape(token)}">'
               f'<span class="mut">Signed in as {html.escape(user)}</span> '
               f'<button type="submit" class="out" style="margin-top:0">Sign out</button></form>')
    doc = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           f'<title>{html.escape(title)} - Fincore Enterprise</title><link rel="stylesheet" href="/static/app.css"></head><body>'
           f'<a class="skip" href="#main">Skip to content</a><header><strong>Fincore Enterprise</strong>{nav}</header>'
           f'<main id="main" tabindex="-1">{body}</main></body></html>')
    return HTMLResponse(doc, status_code=status)


def login_page(error: str = "", status: int = 200) -> HTMLResponse:
    err = f'<p class="err" role="alert">{html.escape(error)}</p>' if error else ""
    body = ('<div class="card"><h1>Sign in</h1>' + err +
            '<form method="post" action="/login" autocomplete="on">'
            '<label for="username">Username</label><input id="username" name="username" type="text" autocomplete="username" required maxlength="32">'
            '<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="128">'
            '<button type="submit">Sign in</button></form></div>')
    return page("Sign in", body, status=status)


# ----------------------------------------------------------------------------- app

STATE: dict = {}


def seed(pool: ConnectionPool, demo_password: str) -> None:
    """Insert the documented demo users, accounts and transactions once (idempotent)."""
    with pool.connection() as conn:
        for username, full_name in DEMO_USERS:
            if conn.execute("SELECT id FROM users WHERE username = %s", (username,)).fetchone():
                continue
            uid = conn.execute(
                "INSERT INTO users (username, full_name, pw_hash) VALUES (%s, %s, %s) RETURNING id",
                (username, full_name, hash_password(demo_password))).fetchone()[0]
            ins = "INSERT INTO transactions (account_id, posted_on, description, amount_cents) VALUES (%s, %s, %s, %s)"
            for idx, (name, last4, balance) in enumerate(DEMO_ACCOUNTS):
                aid = conn.execute(
                    "INSERT INTO accounts (user_id, name, last4) VALUES (%s, %s, %s) RETURNING id",
                    (uid, name, last4)).fetchone()[0]
                if idx != 0:
                    conn.execute(ins, (aid, date.today() - timedelta(days=30), "Opening balance", balance))
                    continue
                total = 0
                for i, (desc, amt) in enumerate(DEMO_TX):
                    total += amt
                    conn.execute(ins, (aid, date.today() - timedelta(days=i * 3 + 1), desc, amt))
                conn.execute(ins, (aid, date.today() - timedelta(days=40), "Opening balance", balance - total))


@asynccontextmanager
async def lifespan(app: FastAPI):
    secret = _env("FINCORE_SESSION_SECRET")
    if not usable_secret(secret):
        raise RuntimeError("FINCORE_SESSION_SECRET must be set to a random value of at least 16 characters")
    STATE["secret"] = secret
    pool = ConnectionPool(_env("FINCORE_DATABASE_URL"), min_size=1, max_size=5, open=False, kwargs={"connect_timeout": 5})
    pool.open(wait=True, timeout=30)
    STATE["pool"] = pool
    demo = _env("FINCORE_DEMO_PASSWORD")
    if usable_secret(demo):
        seed(pool, demo)
    else:
        log.warning("FINCORE_DEMO_PASSWORD not set (or a placeholder): demo users are not seeded")
    try:
        yield
    finally:
        pool.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    res = await call_next(request)
    res.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    res.headers["X-Content-Type-Options"] = "nosniff"
    res.headers["X-Frame-Options"] = "DENY"
    res.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path not in ("/static/app.css", "/healthz"):
        res.headers["Cache-Control"] = "no-store"
    return res


def client_addr(request: Request) -> str:
    # Only the gateway can reach this service, and it overwrites X-Forwarded-For.
    xff = request.headers.get("x-forwarded-for", "")
    return (xff.split(",")[0].strip() or (request.client.host if request.client else "?"))[:45]


async def form(request: Request) -> dict[str, str]:
    body = (await request.body())[:8192].decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}


def current_user(request: Request):
    uid = read_session(STATE["secret"], request.cookies.get(SESSION_COOKIE))
    if uid is None:
        return None
    with STATE["pool"].connection() as conn:
        return conn.execute("SELECT id, username, full_name FROM users WHERE id = %s", (uid,)).fetchone()


@app.get("/healthz")
def healthz() -> PlainTextResponse:
    try:
        with STATE["pool"].connection() as conn:
            conn.execute("SELECT 1")
    except Exception:
        return PlainTextResponse("db unavailable", status_code=503)
    return PlainTextResponse("ok")


@app.get("/static/app.css")
def css() -> Response:
    return Response(CSS, media_type="text/css", headers={"Cache-Control": "public, max-age=3600"})


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    uid, username, full_name = user
    cookie = request.cookies.get(SESSION_COOKIE, "")
    with STATE["pool"].connection() as conn:
        accounts = conn.execute(
            "SELECT a.id, a.name, a.last4, a.currency, COALESCE(SUM(t.amount_cents), 0) "
            "FROM accounts a LEFT JOIN transactions t ON t.account_id = a.id WHERE a.user_id = %s "
            "GROUP BY a.id ORDER BY a.id", (uid,)).fetchall()
        txs = conn.execute(
            "SELECT t.posted_on, a.name, t.description, t.amount_cents, a.currency FROM transactions t "
            "JOIN accounts a ON a.id = t.account_id WHERE a.user_id = %s "
            "ORDER BY t.posted_on DESC, t.id DESC LIMIT 15", (uid,)).fetchall()
    acc_rows = "".join(
        f'<tr><th scope="row">{html.escape(n)} <span class="mut">ending {html.escape(l4)}</span></th>'
        f'<td class="num">{html.escape(money(int(bal), cur))}</td></tr>' for _, n, l4, cur, bal in accounts)
    tx_rows = "".join(
        f'<tr><td>{d.isoformat()}</td><td>{html.escape(n)}</td><td>{html.escape(desc)}</td>'
        f'<td class="num">{html.escape(money(int(a), cur))}</td></tr>' for d, n, desc, a, cur in txs)
    body = (f'<h1>Welcome, {html.escape(full_name)}</h1>'
            f'<section class="card" aria-labelledby="h-acc"><h2 id="h-acc">Accounts</h2><table><caption class="skip">Account balances</caption>'
            f'<thead><tr><th scope="col">Account</th><th scope="col" class="num">Balance</th></tr></thead><tbody>{acc_rows}</tbody></table></section>'
            f'<section class="card" aria-labelledby="h-tx"><h2 id="h-tx">Recent transactions</h2><table><caption class="skip">Recent transactions</caption>'
            f'<thead><tr><th scope="col">Date</th><th scope="col">Account</th><th scope="col">Description</th><th scope="col" class="num">Amount</th></tr></thead>'
            f'<tbody>{tx_rows}</tbody></table></section>')
    return page("Accounts", body, user=username, token=csrf_token(STATE["secret"], cookie))


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=303)
    return login_page()


@app.post("/login")
async def login(request: Request):
    data = await form(request)
    username = data.get("username", "").strip().lower()[:32]
    password = data.get("password", "")[:128]
    keys = (f"ip:{client_addr(request)}", f"user:{username}")
    if throttle.locked(*keys):
        return login_page("Too many failed attempts. Try again in a few minutes.", 429)
    with STATE["pool"].connection() as conn:
        row = conn.execute("SELECT id, pw_hash FROM users WHERE username = %s", (username,)).fetchone()
    ok = verify_password(password, row[1] if row else _DUMMY_HASH)
    if not (row and ok):
        throttle.fail(*keys)
        return login_page("Incorrect username or password.", 401)
    throttle.clear(*keys)
    res = RedirectResponse("/", status_code=303)
    res.set_cookie(SESSION_COOKIE, make_session(STATE["secret"], row[0]), max_age=SESSION_TTL_S, httponly=True,
                   samesite="strict", secure=_env("FINCORE_COOKIE_SECURE").lower() in ("1", "true", "yes"), path="/")
    return res


@app.post("/logout")
async def logout(request: Request):
    data = await form(request)
    cookie = request.cookies.get(SESSION_COOKIE, "")
    res = RedirectResponse("/login", status_code=303)
    if cookie and hmac.compare_digest(data.get("csrf", ""), csrf_token(STATE["secret"], cookie)):
        res.delete_cookie(SESSION_COOKIE, path="/")
    return res
