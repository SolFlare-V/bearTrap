#!/usr/bin/env bash
# Phase 2 "done when" checks (docs/FINAL_PLAN.md section 12). Run from WSL/Linux:
#   bash scripts/verify_phase2.sh
set -u
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
set -a; . ./.env; set +a

PUBLIC="http://127.0.0.1:${PUBLIC_PORT:-8080}"
DASH="http://127.0.0.1:${DASHBOARD_PORT:-8081}"
pass=0; fail=0

ok()   { echo "  PASS  $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail+1)); }
check() {
    local d="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}

tmp_bundle=$(mktemp)
trap 'rm -f "$tmp_bundle"' EXIT

echo "== 1. Isolated bundles & gateway routing"
portal_html=$(curl -s "$PUBLIC/")
echo "$portal_html" | grep -qi "FinCore" && ok "8080 serves FinCore portal" || bad "8080 portal missing FinCore title"
! echo "$portal_html" | grep -qiE "beartrap|dashboard|honeypot" && ok "8080 portal HTML leaks no BearTrap terms" || bad "8080 portal HTML leaked BearTrap term"

portal_assets=$(echo "$portal_html" | grep -oE '/assets/[^"]+\.js')
if [ -n "$portal_assets" ]; then
    leaked=0
    for asset in $portal_assets; do
        curl -s "$PUBLIC$asset" > "$tmp_bundle"
        if grep -qiE "BearTrap|honeypot|vaccinat|LiveFeed|CanaryAlert|decoy|canary|api/sessions|ws/dashboard|Deception Telemetry|SOC //" "$tmp_bundle"; then
            leaked=1
        fi
    done
    [ "$leaked" = 0 ] && ok "8080 portal JS bundles strictly isolated (0 defender strings)" || bad "8080 portal JS bundle contains defender strings"
else
    bad "could not find portal JS asset reference"
fi

dash_html=$(curl -s "$DASH/")
echo "$dash_html" | grep -qi "BearTrap" && ok "8081 serves BearTrap defender dashboard" || bad "8081 dashboard missing BearTrap title"

for blocked_path in /api/health /api/sessions /api/events /ws/dashboard; do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$PUBLIC$blocked_path")
    [ "$code" = 404 ] && ok "8080 blocks $blocked_path (404)" || bad "8080 exposed $blocked_path ($code)"
done

echo "== 2. Decoy login, portal API, terminal WS, & <1s live dashboard feed"
python3 - "$PUBLIC" "$DASH" <<'PY'
import base64
import http.cookiejar
import json
import os
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

public_url = sys.argv[1]
dash_url = sys.argv[2]

failures = []
def assert_true(cond, msg):
    if cond:
        print(f"  PASS  {msg}")
    else:
        print(f"  FAIL  {msg}")
        failures.append(msg)

class SimpleWS:
    def __init__(self, url: str, timeout: float = 5.0, cookie: str | None = None):
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        cookie_line = f"Cookie: {cookie}\r\n" if cookie else ""
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"{cookie_line}"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WS handshake closed")
            buf += chunk
        header_end = buf.index(b"\r\n\r\n") + 4
        head = buf[:header_end].decode("latin1")
        if "101" not in head.splitlines()[0]:
            raise RuntimeError(f"WS handshake failed: {head.splitlines()[0]}")
        self.extra = buf[header_end:]

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        if self.extra:
            take = min(n, len(self.extra))
            out.extend(self.extra[:take])
            self.extra = self.extra[take:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise EOFError("WS connection closed")
            out.extend(chunk)
        return bytes(out)

    def recv_text(self, timeout: float = 3.0) -> str:
        self.sock.settimeout(timeout)
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            payload = bytearray(self._recv_exact(length))
            if masked:
                for i in range(length):
                    payload[i] ^= mask[i % 4]
            if opcode == 0x8:
                raise EOFError("WS close frame")
            if opcode == 0x9:
                self.send_frame(0xA, bytes(payload))
                continue
            if opcode in (0x1, 0x0):
                return payload.decode("utf-8", errors="replace")

    def send_frame(self, opcode: int, data: bytes) -> None:
        mask = os.urandom(4)
        length = len(data)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self.send_frame(0x1, text.encode("utf-8"))

    def close(self) -> None:
        try:
            self.send_frame(0x8, b"")
        except Exception:
            pass
        self.sock.close()

def cookie_header(jar):
    return "; ".join(f"{c.name}={c.value}" for c in jar)

# The defender API now requires the token: log in once and reuse the signed HttpOnly cookie.
dash_cj = http.cookiejar.CookieJar()
dash_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(dash_cj))
login_req = urllib.request.Request(
    f"{dash_url}/api/auth/login",
    data=json.dumps({"token": os.environ["DASH_TOKEN"]}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with dash_opener.open(login_req) as resp:
    assert_true(resp.status == 204 and len(list(dash_cj)) == 1, "defender login with DASH_TOKEN returns 204 and a cookie")

dash_ws_url = dash_url.replace("http://", "ws://") + "/ws/dashboard"
dash_ws = SimpleWS(dash_ws_url, timeout=5.0, cookie=cookie_header(dash_cj))

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

# 1. Unauthenticated dashboard-data rejected
try:
    opener.open(f"{public_url}/api/v1/console/overview")
    assert_true(False, "unauthenticated /api/v1/console/overview returns 401")
except urllib.error.HTTPError as e:
    assert_true(e.code == 401, "unauthenticated /api/v1/console/overview returns 401")

# 2. Bad login (with NUL byte) returns 401 cleanly, sets anon correlation cookie, still blocks dashboard-data
req = urllib.request.Request(
    f"{public_url}/api/v1/auth/login",
    data=json.dumps({"username": "bad\x00user", "password": "wrong\x00pw"}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
try:
    opener.open(req)
    assert_true(False, "bad login with NUL byte returns 401")
except urllib.error.HTTPError as e:
    assert_true(e.code == 401, "bad login with NUL byte returns 401 cleanly")

msg = json.loads(dash_ws.recv_text(2.0))
if msg.get("type") == "session_created":
    msg = json.loads(dash_ws.recv_text(2.0))
assert_true(msg.get("type") == "event" and msg["payload"]["type"] == "LOGIN_ATTEMPT", "failed login pushed to /ws/dashboard")

try:
    opener.open(f"{public_url}/api/v1/console/overview")
    assert_true(False, "failed-login cookie cannot access /api/v1/console/overview")
except urllib.error.HTTPError as e:
    assert_true(e.code == 401, "failed-login cookie still rejected (401) on /api/v1/console/overview")

# 3. SQLi login succeeds (reusing correlated session), fetches aligned portal metadata
req2 = urllib.request.Request(
    f"{public_url}/api/v1/auth/login",
    data=json.dumps({"username": "' OR 1=1 --", "password": "x"}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with opener.open(req2) as resp:
    login_data = json.loads(resp.read().decode())
assert_true(login_data.get("ok") is True and bool(login_data.get("session_id")), "SQLi login accepted with session_id")

with opener.open(f"{public_url}/api/v1/console/overview") as resp:
    portal_data = json.loads(resp.read().decode())
assert_true(
    portal_data.get("host") == "prod-fin-srv-01"
    and bool(portal_data.get("db_notice"))
    and bool(portal_data.get("bait_files", [{}])[0].get("modified")),
    "authenticated /api/v1/console/overview returns aligned host/db/bait_files",
)

# Logout clears cookie
req_out = urllib.request.Request(f"{public_url}/api/v1/auth/logout", data=b"{}", method="POST")
with opener.open(req_out) as resp:
    assert_true(resp.status == 200, "POST /api/v1/auth/logout succeeds")
try:
    opener.open(f"{public_url}/api/v1/console/overview")
    assert_true(False, "after logout /api/v1/console/overview returns 401")
except urllib.error.HTTPError as e:
    assert_true(e.code == 401, "after logout /api/v1/console/overview returns 401")

# Drain buffered events on dash_ws
for _ in range(6):
    try:
        dash_ws.recv_text(0.3)
    except Exception:
        break

# 4. Invalid terminal UUID rejected cleanly
try:
    bad_ws = SimpleWS(public_url.replace("http://", "ws://") + "/ws/shell/not-a-uuid", timeout=3.0)
    try:
        bad_ws.recv_text(1.0)
        assert_true(False, "invalid terminal UUID closed")
    except EOFError:
        assert_true(True, "invalid terminal UUID closed cleanly")
    bad_ws.close()
except Exception:
    assert_true(True, "invalid terminal UUID rejected at handshake")

# 5. Terminal WS -> echo shell -> <1s arrival on /ws/dashboard + NUL resilience + exit
req_term = urllib.request.Request(
    f"{public_url}/api/v1/shell/session",
    data=b"{}",
    headers={"Content-Type": "application/json"},
    method="POST",
)
with opener.open(req_term) as resp:
    term_sid = json.loads(resp.read().decode())["session_id"]

term_ws = SimpleWS(public_url.replace("http://", "ws://") + f"/ws/shell/{term_sid}", timeout=5.0, cookie=cookie_header(cj))
banner = term_ws.recv_text(2.0)
assert_true("prod-fin-srv-01" in banner, "terminal WS sends Ubuntu banner & prompt")

try:
    dash_ws.recv_text(0.3)
except Exception:
    pass

t_send = time.monotonic()
term_ws.send_text(json.dumps({"cmd": "echo phase2_\x00probe"}))
# The defender sees the event at once; the attacker's reply is deliberately delayed by the tarpit (M2).
dash_msg = json.loads(dash_ws.recv_text(1.0))
while dash_msg.get("type") != "event":  # session / profile messages can arrive first
    dash_msg = json.loads(dash_ws.recv_text(1.0))
elapsed_ms = (time.monotonic() - t_send) * 1000
reply = term_ws.recv_text(4.0)
assert_true("phase2_probe" in reply, "shell strips NUL bytes and echoes the command")
assert_true(
    dash_msg.get("type") == "event"
    and dash_msg["payload"]["type"] == "SHELL_CMD"
    and dash_msg["payload"]["input"] == "echo phase2_probe"
    and elapsed_ms < 1000,
    f"terminal input arrived on /ws/dashboard in {elapsed_ms:.1f} ms (<1000 ms)",
)

term_ws.send_text(json.dumps({"cmd": "whoami"}))
help_reply = term_ws.recv_text(3.0)
assert_true("admin" in help_reply, "whoami is answered by the Phase 3 shell")
dash_msg2 = json.loads(dash_ws.recv_text(1.0))
while dash_msg2.get("type") != "event":  # profile_updated / milestone messages can arrive in between
    dash_msg2 = json.loads(dash_ws.recv_text(1.0))
assert_true(dash_msg2["payload"].get("gap_ms") is not None, f"second command computes gap_ms ({dash_msg2['payload'].get('gap_ms')} ms)")

term_ws.send_text(json.dumps({"cmd": "exit"}))
bye = term_ws.recv_text(2.0)
assert_true("logout" in bye, "exit command returns logout and closes")

term_ws.close()
dash_ws.close()

# 6. Defender REST APIs return sessions & events
with dash_opener.open(f"{dash_url}/api/sessions") as resp:
    sess_list = json.loads(resp.read().decode())["sessions"]
assert_true(any(s["id"] == term_sid for s in sess_list), "GET /api/sessions returns terminal session")

with dash_opener.open(f"{dash_url}/api/events?session_id={term_sid}") as resp:
    ev_list = json.loads(resp.read().decode())["events"]
assert_true(len(ev_list) == 3, f"GET /api/events filters by session_id ({len(ev_list)} events)")

sys.exit(1 if failures else 0)
PY
py_rc=$?
[ "$py_rc" = 0 ] && ok "Phase 2 end-to-end Python WS/HTTP suite passed" || bad "Phase 2 end-to-end Python WS/HTTP suite failed"

check "no process-spawning / eval in engine or decoy code" sh scripts/check_no_exec.sh

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
