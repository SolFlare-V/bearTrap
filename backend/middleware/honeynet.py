"""Simulated honeynet: a handful of emulated neighbour hosts the fake shell can "ssh" into.

Everything here is data plus pure functions. Nothing opens a socket, runs a process or touches the real filesystem:
a node is a name, an address, an OS banner, some users, a few bait files and a per-node seed that makes the hosts look
different from each other (uptime, load, last login, disk use). The shell (dungeon_master.py) turns a node into a nested
emulated shell by giving it its own writable overlay of the virtual filesystem.

The bait SSH key is fake: random-looking text derived from the visitor's world key, so a copy that turns up elsewhere
identifies which visitor took it. It unlocks nothing outside this emulation.
"""
from __future__ import annotations

import base64
import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

ENTRY_ID = "prod-fin-srv-01"
DOMAIN = "corp.fincore.internal"
# Same fake database password the portal and /opt/backups/.env.bak show (dungeon_master.DB_PASSWORD; a unit test keeps them equal).
BAIT_DB_PASSWORD = "FinC0re_Pr0d#2025"
ADMIN_REUSE_PASSWORD = "admin123"         # the weak password the portal and sudo already accept
BACKUP_SVC_PASSWORD = "B4ckup!svc25"      # appears only in a shell history line on app-02 (a planted breadcrumb)
MAX_NODE_DEPTH = 3                        # nested hops below the entry host
_MT = 1795512900                          # fixed file mtime base (matches the other bait)

_ROOT_DIRS_OF_ENTRY = ("/opt/backups", "/opt/scripts", "/opt/fincore", "/srv/www", "/var/log/fincore",
                       "/home/admin", "/home/admin_rajesh", "/home/priya.nair", "/var/backups/svc")


@dataclass(frozen=True)
class NodeUser:
    name: str
    uid: int
    gecos: str = ""
    sudo: bool = False
    shell: str = "/bin/bash"

    @property
    def home(self) -> str:
        return "/root" if self.uid == 0 else f"/home/{self.name}"


@dataclass(frozen=True)
class HoneyNode:
    id: str
    ip: str
    os_family: str            # "ubuntu" | "debian"
    os_version: str           # e.g. "20.04.6 LTS"
    codename: str
    kernel: str
    kernel_build: str
    seed: int
    entry: bool = False
    users: tuple[NodeUser, ...] = ()
    key_users: tuple[str, ...] = ()                 # accounts the bait key opens
    passwords: tuple[tuple[str, str], ...] = ()     # (account, password) pairs that also open a login
    ports: tuple[int, ...] = (22,)
    procs: tuple[tuple[str, str], ...] = ()         # (user, command) rows for ps
    history: tuple[str, ...] = ()
    iface: str = "ens160"
    uptime_days: int = 30

    @property
    def name(self) -> str:
        return self.id

    @property
    def fqdn(self) -> str:
        return f"{self.id}.{DOMAIN}"

    @property
    def pretty_os(self) -> str:
        return (f"Ubuntu {self.os_version}" if self.os_family == "ubuntu" else f"Debian GNU/Linux {self.os_version}")

    @property
    def default_user(self) -> str:
        return self.users[0].name if self.users else "admin"


def _hist(*lines: str) -> tuple[str, ...]:
    return tuple(lines)


NODES: tuple[HoneyNode, ...] = (
    HoneyNode(
        id=ENTRY_ID, ip="10.24.8.12", os_family="ubuntu", os_version="22.04.4 LTS", codename="jammy",
        kernel="5.15.0-105-generic", kernel_build="#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024", seed=1201, entry=True,
        users=(NodeUser("admin", 1000, "FinCore Ops", sudo=True),), ports=(22, 443, 8443),
    ),
    HoneyNode(
        id="app-02", ip="10.24.8.13", os_family="debian", os_version="12 (bookworm)", codename="bookworm",
        kernel="6.1.0-18-amd64", kernel_build="#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)", seed=1302, iface="ens192",
        users=(NodeUser("admin", 1000, "FinCore Ops", sudo=True), NodeUser("deploy", 1001, "Deploy service")),
        key_users=("admin", "deploy"), passwords=(("admin", ADMIN_REUSE_PASSWORD),), ports=(22, 8080, 8443), uptime_days=63,
        procs=(("root", "/usr/sbin/sshd -D"), ("deploy", "/usr/bin/java -jar /opt/fincore-app/lib/payroll-app.jar"),
               ("www-data", "nginx: worker process"), ("root", "/usr/sbin/cron -f")),
        history=_hist("cd /opt/fincore-app", "ls -la", "cat .env", "systemctl status payroll-app", "tail -n 80 /var/log/fincore-app/app.log",
                      "psql -h db-admin.corp.fincore.internal -U svc_payroll fincore_prod",
                      "sshpass -p 'B4ckup!svc25' ssh svc_backup@backup-01", "sudo systemctl restart payroll-app", "df -h", "exit"),
    ),
    HoneyNode(
        id="db-admin", ip="10.24.8.14", os_family="ubuntu", os_version="20.04.6 LTS", codename="focal",
        kernel="5.4.0-173-generic", kernel_build="#191-Ubuntu SMP Fri Feb 2 13:55:07 UTC 2024", seed=1403,
        users=(NodeUser("dbadmin", 1000, "Database Admin", sudo=True), NodeUser("svc_payroll", 997, "Payroll service")),
        key_users=("svc_payroll",), passwords=(("svc_payroll", BAIT_DB_PASSWORD),), ports=(22, 5432), uptime_days=112,
        procs=(("root", "/usr/sbin/sshd -D"), ("postgres", "/usr/lib/postgresql/15/bin/postgres -D /var/lib/postgresql/15/main"),
               ("postgres", "postgres: 15/main: checkpointer"), ("postgres", "postgres: 15/main: walwriter")),
        history=_hist("sudo -u postgres psql", "pg_dump -Fc fincore_prod > /srv/pg_dumps/fincore_prod_2026-11-28.dump",
                      "scp /srv/pg_dumps/fincore_prod_2026-11-28.dump svc_backup@backup-01:/srv/backups/pg/", "df -h /srv", "tail -n 40 /var/log/postgresql/postgresql-15-main.log",
                      "cat ~/.pgpass", "exit"),
    ),
    HoneyNode(
        id="backup-01", ip="10.24.8.30", os_family="ubuntu", os_version="18.04.6 LTS", codename="bionic",
        kernel="4.15.0-213-generic", kernel_build="#224-Ubuntu SMP Mon Jun 19 13:30:12 UTC 2023", seed=1504, iface="eth0",
        users=(NodeUser("svc_backup", 998, "Backup service", sudo=False), NodeUser("admin", 1000, "FinCore Ops", sudo=True)),
        key_users=(),   # password only: the password is a breadcrumb in app-02's shell history
        passwords=(("svc_backup", BACKUP_SVC_PASSWORD),), ports=(22, 873), uptime_days=287,
        procs=(("root", "/usr/sbin/sshd -D"), ("root", "/usr/bin/rsync --daemon --no-detach"), ("root", "/usr/sbin/cron -f")),
        history=_hist("cd /srv/backups", "ls -lh pg", "du -sh /srv/backups/*", "rsync -a --delete prod-fin-srv-01:/opt/backups/ /srv/backups/prod-fin-srv-01/",
                      "cat /etc/rsyncd.secrets", "crontab -l", "exit"),
    ),
)
_BY_ID = {n.id: n for n in NODES}


# --------------------------------------------------------------------------------------------------------------
# topology
# --------------------------------------------------------------------------------------------------------------


def all_nodes() -> tuple[HoneyNode, ...]:
    return NODES


def entry_node() -> HoneyNode:
    return _BY_ID[ENTRY_ID]


def get(node_id: str) -> HoneyNode | None:
    return _BY_ID.get(node_id)


def resolve(host: str) -> HoneyNode | None:
    """The node a host name, short name, FQDN or IP refers to; None for an unknown host."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return None
    for n in NODES:
        if h in (n.id, n.fqdn, n.ip):
            return n
    return None


def targets_from(node: HoneyNode) -> list[HoneyNode]:
    """Hosts reachable from `node` (everything but itself and the entry host, which is never a pivot target)."""
    return [n for n in NODES if n.id != node.id and not n.entry]


def node_in_text(text: str) -> HoneyNode | None:
    """First non-entry node whose name or IP appears as a whole word in `text` (used to read a login banner back)."""
    text = re.sub(r"\bfrom \S+", "", text or "")          # "Last login: ... from 10.24.8.13" names the source, not the node
    for n in NODES:
        if n.entry:
            continue
        if re.search(rf"(?<![\w.-]){re.escape(n.id)}(?![\w-])|(?<![\d.]){re.escape(n.ip)}(?![\d.])", text):
            return n
    return None


def _n(node: HoneyNode, tag: str, lo: int, hi: int) -> int:
    digest = hashlib.sha256(f"{node.seed}:{tag}".encode()).hexdigest()
    return lo + int(digest[:8], 16) % (hi - lo + 1)


# --------------------------------------------------------------------------------------------------------------
# bait key and credentials
# --------------------------------------------------------------------------------------------------------------


def bait_private_key(world_key: str) -> str:
    """A fake OpenSSH private key, different for every visitor (random-looking bytes, not a usable key)."""
    h = hashlib.sha512(f"beartrap-ssh-bait:{world_key}".encode()).digest()
    raw = b""
    while len(raw) < 1000:
        h = hashlib.sha512(h).digest()
        raw += h
    body = base64.b64encode(b"openssh-key-v1\x00" + raw[:1000]).decode()
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


def bait_public_key(world_key: str) -> str:
    blob = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + hashlib.sha256(f"pub:{world_key}".encode()).digest() * 4).decode()
    return f"ssh-rsa {blob} deploy@{ENTRY_ID}\n"


def key_matches(text: str, world_key: str) -> bool:
    """Is `text` the visitor's own bait private key (whitespace and line wrapping do not matter)?"""
    norm = lambda s: "".join((s or "").split())  # noqa: E731
    return bool(text) and norm(text) == norm(bait_private_key(world_key))


def key_token(world_key: str) -> str:
    return hashlib.sha256(f"beartrap-ssh-bait:{world_key}".encode()).hexdigest()[:12]


def key_login_ok(node: HoneyNode, user: str, key_texts: list[str], world_key: str) -> bool:
    return user in node.key_users and any(key_matches(t, world_key) for t in key_texts)


def password_ok(node: HoneyNode, user: str, password: str) -> bool:
    return any(u == user and p == password for u, p in node.passwords)


# --------------------------------------------------------------------------------------------------------------
# command-line parsing (pure)
# --------------------------------------------------------------------------------------------------------------

_SSH_VALUE_FLAGS = set("bcDEeFIiJLlmOopQRSWw")
_SCP_VALUE_FLAGS = set("cFiJloPSX")


@dataclass
class SshArgs:
    user: str | None = None
    host: str = ""
    port: int = 22
    identity: list[str] = field(default_factory=list)
    command: str = ""
    error: str | None = None


def parse_ssh_args(args: list[str]) -> SshArgs:
    out = SshArgs()
    i = 0
    rest: list[str] = []
    while i < len(args):
        a = args[i]
        if rest:                       # everything after the host is the remote command
            rest.append(a)
            i += 1
            continue
        if a == "--":
            i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            flag = a[1]
            val = a[2:] if len(a) > 2 else None
            if flag in _SSH_VALUE_FLAGS:
                if val is None:
                    val = args[i + 1] if i + 1 < len(args) else ""
                    i += 1
                if flag == "i":
                    out.identity.append(val)
                elif flag == "p":
                    out.port = int(val) if val.isdigit() and 0 < int(val) < 65536 else -1
                elif flag == "l":
                    out.user = val
                elif flag == "o":
                    m = re.match(r"(?i)^(user|port)[= ](.+)$", val)
                    if m and m.group(1).lower() == "user":
                        out.user = m.group(2).strip()
                    elif m and m.group(2).strip().isdigit():
                        out.port = int(m.group(2).strip())
                elif flag == "J":
                    pass
            i += 1
            continue
        target = a
        if "@" in target:
            user, _, host = target.rpartition("@")
            out.user = out.user or user or None
        else:
            host = target
        out.host = host.strip("[]")
        rest.append("")                # marker: the host has been seen
        i += 1
    out.command = " ".join(rest[1:]) if rest else ""
    if not out.host:
        out.error = "usage"
    return out


_REMOTE = re.compile(r"^(?:([A-Za-z0-9_.-]+)@)?([A-Za-z0-9_.-]+):(.*)$")


@dataclass
class ScpArgs:
    identity: list[str] = field(default_factory=list)
    port: int = 22
    recursive: bool = False
    paths: list[str] = field(default_factory=list)
    error: str | None = None


def parse_scp_args(args: list[str]) -> ScpArgs:
    out = ScpArgs()
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            flag = a[1]
            val = a[2:] if len(a) > 2 else None
            if flag in _SCP_VALUE_FLAGS:
                if val is None:
                    val = args[i + 1] if i + 1 < len(args) else ""
                    i += 1
                if flag == "i":
                    out.identity.append(val)
                elif flag == "P":
                    out.port = int(val) if val.isdigit() and 0 < int(val) < 65536 else -1
            elif flag == "r":
                out.recursive = True
        else:
            out.paths.append(a)
        i += 1
    if len(out.paths) < 2:
        out.error = "usage"
    return out


def split_remote(spec: str) -> tuple[str | None, str, str] | None:
    """`user@host:path` -> (user, host, path); None for a local path."""
    if spec.startswith(("/", "./", "../", "~")):
        return None
    m = _REMOTE.match(spec)
    return (m.group(1), m.group(2), m.group(3) or ".") if m else None


def parse_ssh_config(text: str) -> dict[str, dict[str, str]]:
    """Minimal ~/.ssh/config reader: {alias: {hostname, user, identityfile}} (no wildcards)."""
    out: dict[str, dict[str, str]] = {}
    cur: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, val = line.partition(" ")
        key, val = key.lower(), val.strip()
        if key == "host":
            cur = [h for h in val.split() if "*" not in h and "?" not in h]
            for h in cur:
                out.setdefault(h, {})
        elif key in ("hostname", "user", "identityfile"):
            for h in cur:
                out[h][key] = val
    return out


def ports_in(spec: str, limit: int = 20) -> list[int]:
    """Ports from `nc -z` arguments: "22", "20-25" (bounded)."""
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", spec)
    if not m:
        return []
    lo = int(m.group(1))
    hi = int(m.group(2) or lo)
    if not (0 < lo <= 65535 and 0 < hi <= 65535) or hi < lo:
        return []
    return list(range(lo, min(hi, lo + limit - 1) + 1))


# --------------------------------------------------------------------------------------------------------------
# what the visitor sees on a node
# --------------------------------------------------------------------------------------------------------------


def _fmt(ts: float) -> str:
    return time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(ts))


def login_banner(node: HoneyNode, now: float, from_ip: str) -> str:
    """Login text printed after a successful ssh (the Last login line names where the visitor came from)."""
    load = _n(node, "load", 3, 61) / 100
    procs = _n(node, "procs", 96, 188)
    disk = _n(node, "disk", 18, 71)
    mem = _n(node, "mem", 22, 64)
    last = _fmt(now - 3600 * _n(node, "lastlogin", 4, 90))
    if node.os_family == "debian":
        return (f"Linux {node.id} {node.kernel} {node.kernel_build} x86_64\n\n"
                "The programs included with the Debian GNU/Linux system are free software;\n"
                "the exact distribution terms for each program are described in the\n"
                "individual files in /usr/share/doc/*/copyright.\n\n"
                "Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\n"
                "permitted by applicable law.\n"
                f"Last login: {last} from {from_ip}\n")
    pro = " * Support:        https://ubuntu.com/advantage\n" if node.codename in ("bionic", "focal") else " * Support:        https://ubuntu.com/pro\n"
    return (f"Welcome to Ubuntu {node.os_version} (GNU/Linux {node.kernel} x86_64)\n\n"
            " * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n" + pro +
            f"\n  System information as of {_fmt(now)}\n\n"
            f"  System load:  {load:<18.2f} Processes:             {procs}\n"
            f"  Usage of /:   {disk}.{_n(node, 'disk2', 0, 9)}% of 48.96GB   Users logged in:       1\n"
            f"  Memory usage: {mem}%                IPv4 address for {node.iface}: {node.ip}\n"
            f"  Swap usage:   0%\n\nLast login: {last} from {from_ip}\n")


def uname_text(node: HoneyNode, flags: str) -> str:
    letters = flags.lstrip("-")
    if not letters or letters == "s":
        return "Linux"
    if "a" in letters:
        return f"Linux {node.id} {node.kernel} {node.kernel_build} x86_64 x86_64 x86_64 GNU/Linux"
    parts = {"s": "Linux", "n": node.id, "r": node.kernel, "v": node.kernel_build, "m": "x86_64", "p": "x86_64", "i": "x86_64", "o": "GNU/Linux"}
    return " ".join(parts[c] for c in "snrvmpio" if c in letters) or "Linux"


def uptime_seconds(node: HoneyNode) -> int:
    return node.uptime_days * 86400 + _n(node, "uptime", 3600, 80000)


def ping_rtt_ms(node: HoneyNode) -> float:
    return 0.35 + _n(node, "rtt", 0, 60) / 100


def os_release(node: HoneyNode) -> str:
    if node.os_family == "debian":
        return ('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\n'
                'VERSION_CODENAME=bookworm\nID=debian\nHOME_URL="https://www.debian.org/"\nSUPPORT_URL="https://www.debian.org/support"\n'
                'BUG_REPORT_URL="https://bugs.debian.org/"\n')
    ver = node.os_version.split()[0]
    return (f'NAME="Ubuntu"\nVERSION="{node.os_version} ({node.codename.capitalize()})"\nID=ubuntu\nID_LIKE=debian\n'
            f'PRETTY_NAME="Ubuntu {node.os_version}"\nVERSION_ID="{ver[:5]}"\nHOME_URL="https://www.ubuntu.com/"\n'
            f'VERSION_CODENAME={node.codename}\nUBUNTU_CODENAME={node.codename}\n')


def lsb_release_text(node: HoneyNode) -> str:
    if node.os_family == "debian":
        return ("No LSB modules are available.\nDistributor ID:\tDebian\nDescription:\tDebian GNU/Linux 12 (bookworm)\n"
                "Release:\t12\nCodename:\tbookworm")
    return (f"No LSB modules are available.\nDistributor ID:\tUbuntu\nDescription:\tUbuntu {node.os_version}\n"
            f"Release:\t{node.os_version.split()[0][:5]}\nCodename:\t{node.codename}")


def ps_text(node: HoneyNode, user: str, aux: bool) -> str:
    """Tiny process table for the node (its services plus the visitor's own shell)."""
    rows = [("root", 1, "/sbin/init")] + [(u, 400 + 37 * i, c) for i, (u, c) in enumerate(node.procs)]
    rows += [(user, 2301, "-bash"), (user, 2377, "ps aux" if aux else "ps -ef")]
    if aux:
        head = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
        body = [f"{u:<8} {pid:>7}  0.{pid % 7}  0.{pid % 9} {20000 + pid * 3:>6} {3000 + pid:>5} ?        Ss   Nov28   0:0{pid % 10} {c}" for u, pid, c in rows]
    else:
        head = "UID          PID    PPID  C STIME TTY          TIME CMD"
        body = [f"{u:<8} {pid:>7} {1 if pid != 1 else 0:>7}  0 Nov28 ?        00:00:0{pid % 10} {c}" for u, pid, c in rows]
    return "\n".join([head] + body)


# --------------------------------------------------------------------------------------------------------------
# accounts
# --------------------------------------------------------------------------------------------------------------

_SYSTEM_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin", "sync:x:4:65534:sync:/bin:/bin/sync", "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
    "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin", "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin",
    "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin", "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin",
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin", "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin", "messagebus:x:103:106::/nonexistent:/usr/sbin/nologin",
    "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin",
)
_SYSTEM_GROUPS = ("root:x:0:", "daemon:x:1:", "bin:x:2:", "sys:x:3:", "adm:x:4:", "tty:x:5:", "disk:x:6:", "lp:x:7:", "mail:x:8:", "man:x:12:",
                  "proxy:x:13:", "www-data:x:33:", "backup:x:34:", "users:x:100:", "nogroup:x:65534:")


def passwd_text(node: HoneyNode) -> str:
    lines = list(_SYSTEM_PASSWD)
    if node.id == "db-admin":
        lines.append("postgres:x:120:125:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash")
    for u in node.users:
        lines.append(f"{u.name}:x:{u.uid}:{u.uid}:{u.gecos}:{u.home}:{u.shell}")
    return "\n".join(lines) + "\n"


def group_text(node: HoneyNode) -> str:
    sudoers = ",".join(u.name for u in node.users if u.sudo)
    lines = [ln for ln in _SYSTEM_GROUPS]
    lines.append(f"sudo:x:27:{sudoers}")
    if node.id == "app-02":
        lines.append("app:x:990:deploy")
    if node.id == "db-admin":
        lines.append("postgres:x:125:svc_payroll")
    for u in node.users:
        lines.append(f"{u.name}:x:{u.uid}:")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------------------------
# filesystem overlay of a node (what makes it different from the entry host)
# --------------------------------------------------------------------------------------------------------------


def _f(text: str, *, m: int = 0o644, u: str = "root", g: str | None = None, mt: int = _MT) -> dict[str, Any]:
    return {"t": "f", "m": m, "u": u, "g": g or u, "mt": mt, "s": len(text.encode()), "x": text}


def _d(*, m: int = 0o755, u: str = "root", g: str | None = None, sealed: bool = False, mt: int = _MT) -> dict[str, Any]:
    raw: dict[str, Any] = {"t": "d", "m": m, "u": u, "g": g or u, "mt": mt}
    if sealed:
        raw["sealed"] = 1
    return raw


_APP_ENV = """# payroll-app runtime config (managed by deploy tooling)
SPRING_PROFILES_ACTIVE=prod
SERVER_PORT=8443
DB_HOST=db-admin.corp.fincore.internal
DB_PORT=5432
DB_NAME=fincore_prod
DB_USER=svc_payroll
DB_PASS=FinC0re_Pr0d#2025
LEDGER_UPSTREAM=https://prod-fin-srv-01.corp.fincore.internal:8443
"""

_APP_LOG = """2026-12-04 02:00:01 INFO  PayrollBatch  - nightly sync started (run 20261204-0200)
2026-12-04 02:00:03 INFO  PayrollBatch  - connected to db-admin.corp.fincore.internal:5432 as svc_payroll
2026-12-04 02:07:44 INFO  PayrollBatch  - 1832 payslips exported
2026-12-04 02:07:45 WARN  PayrollBatch  - archive upload to backup-01 delayed (rsync busy)
2026-12-04 02:09:12 INFO  PayrollBatch  - nightly sync finished
"""

_PGPASS = "db-admin.corp.fincore.internal:5432:fincore_prod:svc_payroll:FinC0re_Pr0d#2025\n"
_PG_LOG = """2026-12-04 02:00:03.114 UTC [3341] svc_payroll@fincore_prod LOG:  connection authorized: user=svc_payroll database=fincore_prod
2026-12-04 02:30:00.552 UTC [911] LOG:  checkpoint starting: time
2026-12-04 02:30:12.870 UTC [911] LOG:  checkpoint complete: wrote 412 buffers (2.5%)
"""
_RSYNCD_SECRETS = "svc_backup:B4ckup!svc25\n"
_BACKUP_INDEX = """Backup index (backup-01) - generated nightly
pg/fincore_prod_2026-11-28.dump        1.1G
prod-fin-srv-01/payroll_archive_2019-2026.tar.gz   4.1G
app-02/releases-2026-11.tar.gz         312M
Retention: 90 days, off-site copy Fridays.
"""


def _hosts(node: HoneyNode) -> str:
    others = [f"{n.ip} {n.fqdn} {n.id}" for n in NODES if n.id != node.id]
    return f"127.0.0.1 localhost\n127.0.1.1 {node.fqdn} {node.id}\n" + "\n".join(others) + "\n"


def _authlog(node: HoneyNode, now: float) -> str:
    out = []
    for i in range(6):
        ts = time.strftime("%b %e %H:%M:%S", time.gmtime(now - 3600 * (i * 5 + _n(node, f"auth{i}", 1, 4))))
        out.append(f"{ts} {node.id} sshd[{2000 + _n(node, f'pid{i}', 1, 900)}]: Accepted publickey for {node.default_user} from 10.24.8.12 port {40000 + i * 311} ssh2")
    return "\n".join(out) + "\n"


def entry_bait_files(world_key: str, user: str = "admin") -> dict[str, dict[str, Any]]:
    """Files planted on the ENTRY host (first shell of a visitor): the SSH key and a config that names the next hosts."""
    config = ("Host app-02\n    HostName 10.24.8.13\n    User deploy\n    IdentityFile ~/.ssh/id_rsa\n\n"
              "Host db-admin\n    HostName db-admin.corp.fincore.internal\n    User svc_payroll\n    IdentityFile ~/.ssh/id_rsa\n\n"
              "Host backup\n    HostName 10.24.8.30\n    User svc_backup\n    IdentityFile ~/.ssh/id_rsa\n")
    home = f"/home/{user}/.ssh"
    return {
        f"{home}/id_rsa": _f(bait_private_key(world_key), m=0o600, u=user),
        f"{home}/id_rsa.pub": _f(bait_public_key(world_key), m=0o644, u=user),
        f"{home}/config": _f(config, m=0o600, u=user),
    }


def build_overlay(node: HoneyNode, exists: Callable[[str], bool], now: float | None = None, world_key: str = "") -> dict[str, dict[str, Any]]:
    """Writable overlay that turns the shared base filesystem into this node. `exists(path)` tells which base paths exist
    (so only missing parent directories are added). Deterministic for a node (the per-node seed shapes the details)."""
    now = time.time() if now is None else now
    ov: dict[str, dict[str, Any]] = {p: {"del": 1} for p in _ROOT_DIRS_OF_ENTRY}
    files: dict[str, dict[str, Any]] = {}

    def put(path: str, raw: dict[str, Any]) -> None:
        files[path] = raw

    boot = int(now) - uptime_seconds(node)
    put("/etc/hostname", _f(node.id + "\n", mt=boot))
    put("/etc/hosts", _f(_hosts(node), mt=boot))
    put("/etc/os-release", _f(os_release(node), mt=boot))
    put("/etc/issue", _f(("Debian GNU/Linux 12 \\n \\l\n\n" if node.os_family == "debian" else f"Ubuntu {node.os_version} \\n \\l\n\n"), mt=boot))
    put("/etc/motd", _f("", mt=boot))
    put("/var/log/auth.log", _f(_authlog(node, now), m=0o640, u="syslog", g="adm"))
    put("/var/log/syslog", _f(f"{time.strftime('%b %e %H:%M:%S', time.gmtime(now - 600))} {node.id} CRON[2207]: (root) CMD (run-parts /etc/cron.hourly)\n", m=0o640, u="syslog", g="adm"))

    for u in node.users:
        if u.uid == 0:
            continue
        hist = "\n".join(node.history) + "\n"
        put(u.home, _d(m=0o750, u=u.name, sealed=True))
        for rc in (".bashrc", ".profile", ".bash_logout"):
            put(f"{u.home}/{rc}", _f(f"# ~/{rc}\n", u=u.name))
        put(f"{u.home}/.bash_history", _f(hist, m=0o600, u=u.name))
        put(f"{u.home}/.ssh", _d(m=0o700, u=u.name))
        put(f"{u.home}/.ssh/authorized_keys", _f(f"ssh-rsa AAAAB3NzaC1yc2E{_n(node, 'ak', 100000, 999999)}== ops@prod-fin-srv-01\n", m=0o600, u=u.name))

    if node.id == "app-02":
        for u in node.users:   # the same deploy key is reused here (classic key reuse), so the chain can continue
            put(f"{u.home}/.ssh/id_rsa", _f(bait_private_key(world_key), m=0o600, u=u.name))
        put("/home/admin/notes.txt", _f("app-02 todo\n- rotate deploy key after Q4\n- move payroll-app DB creds into vault (still in /opt/fincore-app/.env)\n- backup-01 rsync is slow again\n", u="admin"))
        put("/home/deploy/.ssh/config", _f("Host backup-01\n    User svc_backup\n", m=0o600, u="deploy"))
        put("/opt/fincore-app", _d(u="root", g="app", m=0o750))
        put("/opt/fincore-app/.env", _f(_APP_ENV, m=0o640, u="root", g="app"))
        put("/opt/fincore-app/lib", _d(u="root", g="app", m=0o750))
        put("/opt/fincore-app/lib/payroll-app.jar", {"t": "f", "m": 0o640, "u": "root", "g": "app", "mt": _MT, "s": 41_220_914, "b": True})
        put("/var/log/fincore-app", _d(u="deploy", g="app", m=0o750))
        put("/var/log/fincore-app/app.log", _f(_APP_LOG, m=0o640, u="deploy", g="app"))
    elif node.id == "db-admin":
        put("/home/svc_payroll/.pgpass", _f(_PGPASS, m=0o600, u="svc_payroll"))
        put("/home/dbadmin/notes.txt", _f("db-admin notes\n- dumps in /srv/pg_dumps, copied to backup-01 nightly (svc_backup)\n- staging copy finance-db-02 is NOT masked\n", u="dbadmin"))
        put("/srv/pg_dumps", _d(u="postgres", g="postgres", m=0o750))
        put("/srv/pg_dumps/fincore_prod_2026-11-28.dump", {"t": "f", "m": 0o640, "u": "postgres", "g": "postgres", "mt": _MT, "s": 1_204_551_680, "b": True})
        put("/var/lib/postgresql", _d(u="postgres", g="postgres", m=0o700))
        put("/var/log/postgresql", _d(u="postgres", g="adm", m=0o755))
        put("/var/log/postgresql/postgresql-15-main.log", _f(_PG_LOG, m=0o640, u="postgres", g="adm"))
    elif node.id == "backup-01":
        put("/etc/rsyncd.secrets", _f(_RSYNCD_SECRETS, m=0o640, u="root", g="svc_backup"))
        put("/srv/backups", _d(u="svc_backup", g="svc_backup", m=0o750))
        put("/srv/backups/INDEX.txt", _f(_BACKUP_INDEX, m=0o640, u="svc_backup"))
        put("/srv/backups/pg", _d(u="svc_backup", g="svc_backup", m=0o750))
        put("/srv/backups/pg/fincore_prod_2026-11-28.dump", {"t": "f", "m": 0o640, "u": "svc_backup", "g": "svc_backup", "mt": _MT, "s": 1_204_551_680, "b": True})
        put("/srv/backups/prod-fin-srv-01", _d(u="svc_backup", g="svc_backup", m=0o750))
        put("/srv/backups/prod-fin-srv-01/payroll_archive_2019-2026.tar.gz", {"t": "f", "m": 0o640, "u": "svc_backup", "g": "svc_backup", "mt": _MT, "s": 4_412_907_520, "b": True})

    ov.update(files)
    # parents that do not exist in the base image (new top-level folders such as /srv/backups)
    for path in sorted(files, key=len):
        parent = path.rsplit("/", 1)[0] or "/"
        chain = []
        while parent not in ("", "/") and parent not in ov and not exists(parent):
            chain.append(parent)
            parent = parent.rsplit("/", 1)[0] or "/"
        for p in reversed(chain):
            ov[p] = _d()
    return ov


# --------------------------------------------------------------------------------------------------------------
# per-node state inside the visitor's world
# --------------------------------------------------------------------------------------------------------------


def node_store(root_records: dict[str, Any], node_id: str) -> dict[str, Any]:
    """The persistent {files, records} pair of one node, kept inside the visitor's world records (JSON-friendly)."""
    hn = root_records.setdefault("honeynet", {})
    return hn.setdefault("nodes", {}).setdefault(node_id, {"files": None, "records": {}})


class NodeWorld:
    """World-shaped view of one node: its own files and records, while dirty/visit counters belong to the root world.

    The shell swaps `sh.world` for this while the visitor is on the node, so every per-world feature (history, invented
    files, caches, extra accounts) is kept per host and saved through the root world."""

    def __init__(self, root: Any, node_id: str) -> None:
        self.root = root
        self.node_id = node_id
        store = node_store(root.records, node_id)
        self.files: dict[str, Any] = store["files"] if store["files"] is not None else {}
        store["files"] = self.files
        self.records: dict[str, Any] = store["records"]

    @property
    def key(self) -> str:
        return self.root.key

    @property
    def visits(self) -> int:
        return self.root.visits

    @property
    def dirty(self) -> bool:
        return self.root.dirty

    @dirty.setter
    def dirty(self, value: bool) -> None:
        if value:
            self.root.dirty = True

    @property
    def active(self) -> int:
        return self.root.active

    @property
    def commands(self) -> int:
        return self.root.commands

    @commands.setter
    def commands(self, value: int) -> None:
        self.root.commands = value
