"""Realistic output for system-information commands, built from the Ghost Admin data (read-only volume).

Everything is deterministic given the current time, so repeated commands agree with each other and with the
logs the Ghost Admin writes. Nothing here executes anything.
"""
from __future__ import annotations

import json
import math
import os
import re
import time
from datetime import datetime, timezone
from typing import Any

HOSTNAME = "prod-fin-srv-01"
HOST_IP = "10.24.8.12"
KERNEL = "5.15.0-105-generic"
KERNEL_BUILD = "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024"
MEM_TOTAL_MB = 7937
SWAP_TOTAL_MB = 2048

_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _parse_iso(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class GhostData:
    """Reads the files written by the decoy container's Ghost Admin (mounted read-only at /ghost)."""

    def __init__(self, ghost_dir: str, clock=time.time) -> None:
        self.dir = ghost_dir
        self.clock = clock
        self._cache: dict[str, tuple[float, float, str]] = {}

    def _read(self, name: str, limit: int = 262_144) -> str:
        path = os.path.join(self.dir, name)
        try:
            st = os.stat(path)
        except OSError:
            return ""
        cached = self._cache.get(name)
        if cached and cached[0] == st.st_mtime and self.clock() - cached[1] < 5:
            return cached[2]
        try:
            with open(path, "rb") as fh:
                if st.st_size > limit:
                    fh.seek(-limit, os.SEEK_END)
                    fh.readline()  # drop the partial first line
                data = fh.read().decode("utf-8", "replace")
        except OSError:
            return ""
        self._cache[name] = (st.st_mtime, self.clock(), data)
        return data

    def log_text(self, name: str) -> str:
        return self._read(name)

    def boot_time(self) -> float:
        ts = _parse_iso(self._read("boot_time", 200).strip().splitlines()[0] if self._read("boot_time", 200).strip() else None)
        return ts if ts is not None else self.clock() - 47 * 86400

    def _json(self, name: str) -> dict[str, Any]:
        try:
            val = json.loads(self._read(name) or "{}")
        except ValueError:
            return {}
        return val if isinstance(val, dict) else {}

    def sessions(self) -> list[dict[str, Any]]:
        items = self._json("sessions.json").get("sessions", [])
        return [i for i in items if isinstance(i, dict) and i.get("user")]

    def processes(self) -> list[dict[str, Any]]:
        items = self._json("processes.json").get("processes", [])
        return [i for i in items if isinstance(i, dict) and "pid" in i and "cmd" in i]

    def recent_logins(self, limit: int = 40) -> list[tuple[float, str, str]]:
        """(epoch, user, from_ip) parsed from 'Accepted ... for USER from IP' lines of auth.log, newest first."""
        out: list[tuple[float, str, str]] = []
        year = _utc(self.clock()).year
        rx = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) \S+ sshd\[\d+\]: Accepted \S+ for (\S+) from (\S+)")
        for line in reversed(self.log_text("auth.log").splitlines()):
            m = rx.match(line)
            if not m:
                continue
            try:
                mon = _MONTHS.index(m.group(1)) + 1
                ts = datetime(year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc).timestamp()
            except ValueError:
                continue
            if ts > self.clock() + 86400:  # a log from "last December" read in January
                ts = datetime(year - 1, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=timezone.utc).timestamp()
            out.append((ts, m.group(6), m.group(7)))
            if len(out) >= limit:
                break
        return out


# --------------------------------------------------------------------------------------------------------------
# time-based numbers
# --------------------------------------------------------------------------------------------------------------


def load_average(now: float) -> tuple[float, float, float]:
    base = 0.35 + 0.25 * math.sin(now / 900.0) + 0.1 * math.sin(now / 130.0)
    return (max(0.02, base), max(0.02, base * 0.9 + 0.03), max(0.02, base * 0.82 + 0.05))


def fmt_date(now: float) -> str:
    d = _utc(now)
    return f"{_DAYS[d.weekday()]} {_MONTHS[d.month - 1]} {d.day:2d} {d:%H:%M:%S} UTC {d.year}"


def uptime_parts(now: float, boot: float) -> tuple[int, int, int]:
    secs = max(0, int(now - boot))
    return secs // 86400, (secs % 86400) // 3600, (secs % 3600) // 60


def uptime_line(now: float, boot: float, users: int) -> str:
    days, hours, mins = uptime_parts(now, boot)
    l1, l5, l15 = load_average(now)
    d = _utc(now)
    return f" {d:%H:%M:%S} up {days} days, {hours:2d}:{mins:02d},  {users} users,  load average: {l1:.2f}, {l5:.2f}, {l15:.2f}"


def uptime_pretty(now: float, boot: float) -> str:
    days, hours, mins = uptime_parts(now, boot)
    return f"up {days} days, {hours} hours, {mins} minutes"


# --------------------------------------------------------------------------------------------------------------
# who / w / last
# --------------------------------------------------------------------------------------------------------------


def attacker_origin(key: str) -> str:
    """A stable, plausible internal source address for this attacker (shown in who/w/last)."""
    h = sum(ord(c) * (i + 3) for i, c in enumerate(key or "x"))
    return f"10.24.0.{20 + h % 180}"


def _login_str(ts: float) -> str:
    return f"{_utc(ts):%Y-%m-%d %H:%M}"


def render_who(ghost: GhostData, user: str, login_ts: float, origin: str, tty: str) -> str:
    rows = [(s["user"], s.get("tty", "pts/0"), _parse_iso(s.get("login")) or login_ts, s.get("from", "")) for s in ghost.sessions()]
    rows.append((user, tty, login_ts, origin))
    rows.sort(key=lambda r: r[2])
    return "\n".join(f"{u:<8} {t:<12} {_login_str(ts)} ({frm})" for u, t, ts, frm in rows)


def render_w(ghost: GhostData, now: float, boot: float, user: str, login_ts: float, origin: str, tty: str) -> str:
    sessions = ghost.sessions()
    lines = [uptime_line(now, boot, len(sessions) + 1)]
    lines.append("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT")
    rows = []
    for s in sessions:
        ts = _parse_iso(s.get("login")) or now - 3600
        rows.append((s["user"], s.get("tty", "pts/0"), s.get("from", ""), ts, int(s.get("idle_s", 30)), "-bash"))
    rows.append((user, tty, origin, login_ts, 0, "w"))
    for u, t, frm, ts, idle, what in rows:
        idle_s = f"{idle // 60}:{idle % 60:02d}" if idle >= 60 else f"{idle}.00s"
        lines.append(f"{u:<8} {t:<8} {frm:<16} {_utc(ts):%H:%M}   {idle_s:>6}  0.{(ts % 70):02.0f}s  0.0{int(ts) % 9}s {what}")
    return "\n".join(lines)


def render_last(ghost: GhostData, user: str, login_ts: float, origin: str, tty: str, now: float, limit: int = 12) -> str:
    rows: list[str] = [f"{user:<8} {tty:<12} {origin:<16} {_utc(login_ts):%a %b %e %H:%M}   still logged in"]
    for ts, u, frm in ghost.recent_logins(limit):
        dur = 5 + int(ts) % 55
        end = _utc(ts + dur * 60)
        rows.append(f"{u:<8} pts/{int(ts) % 4:<8} {frm:<16} {_utc(ts):%a %b %e %H:%M} - {end:%H:%M}  (00:{dur:02d})")
    boot = ghost.boot_time()
    rows.append(f"reboot   system boot  {KERNEL:<16} {_utc(boot):%a %b %e %H:%M}   still running")
    rows.append("")
    rows.append(f"wtmp begins {_utc(boot - 20 * 86400):%a %b %e %H:%M:%S %Y}")
    return "\n".join(rows)


# --------------------------------------------------------------------------------------------------------------
# ps / top
# --------------------------------------------------------------------------------------------------------------


def _ps_row(user: str, pid: int, cpu: float, mem: float, vsz: int, rss: int, tty: str, stat: str, start: str, tm: str, cmd: str) -> str:
    shown = user if len(user) <= 8 else user[:7] + "+"
    return f"{shown:<8} {pid:>7} {cpu:>4.1f} {mem:>4.1f} {vsz:>6} {rss:>5} {tty:<8} {stat:<4} {start:<5} {tm:>6} {cmd}"


def own_processes(user: str, tty: str, now: float, login_ts: float, pid_base: int, cmd: str) -> list[dict[str, Any]]:
    return [
        {"pid": pid_base - 2, "user": user, "cpu": 0.0, "mem": 0.1, "vsz": 14860, "rss": 5420, "tty": tty, "stat": "Ss", "start": f"{_utc(login_ts):%H:%M}", "time": "0:00", "cmd": "-bash"},
        {"pid": pid_base, "user": user, "cpu": 0.0, "mem": 0.0, "vsz": 11476, "rss": 3280, "tty": tty, "stat": "R+", "start": f"{_utc(now):%H:%M}", "time": "0:00", "cmd": cmd},
    ]


def render_ps(procs: list[dict[str, Any]], mode: str, user: str, tty: str) -> str:
    """mode: 'aux' (BSD, all) | 'ef' (POSIX, all) | 'me' (own processes, short)."""
    if mode == "me":
        own = [p for p in procs if p.get("user") == user and p.get("tty") == tty]
        lines = ["    PID TTY          TIME CMD"]
        for p in own:
            lines.append(f"{p['pid']:>7} {tty:<8} {'00:00:00':>8} {os.path.basename(str(p['cmd']).split()[0].lstrip('-'))}")
        return "\n".join(lines)
    if mode == "ef":
        lines = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
        for p in procs:
            ppid = 0 if p["pid"] in (1, 2) else (2 if str(p["cmd"]).startswith("[") else 1)
            lines.append(f"{str(p['user'])[:8]:<8} {p['pid']:>7} {ppid:>7}  0 {str(p.get('start', 'Oct16'))[:5]:<5} {p.get('tty', '?'):<8} {p.get('time', '0:00'):>8} {p['cmd']}")
        return "\n".join(lines)
    lines = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
    for p in procs:
        lines.append(_ps_row(str(p["user"]), int(p["pid"]), float(p.get("cpu", 0)), float(p.get("mem", 0)), int(p.get("vsz", 0)), int(p.get("rss", 0)),
                             str(p.get("tty", "?")), str(p.get("stat", "S")), str(p.get("start", "Oct16")), str(p.get("time", "0:00")), str(p["cmd"])))
    return "\n".join(lines)


def render_top(procs: list[dict[str, Any]], now: float, boot: float, users: int) -> str:
    l1, l5, l15 = load_average(now)
    d = _utc(now)
    days, hours, mins = uptime_parts(now, boot)
    total = len(procs)
    head = [
        f"top - {d:%H:%M:%S} up {days} days, {hours:2d}:{mins:02d},  {users} users,  load average: {l1:.2f}, {l5:.2f}, {l15:.2f}",
        f"Tasks: {total:>3} total,   1 running, {total - 1:>3} sleeping,   0 stopped,   0 zombie",
        "%Cpu(s):  2.3 us,  0.7 sy,  0.0 ni, 96.6 id,  0.3 wa,  0.0 hi,  0.1 si,  0.0 st",
        f"MiB Mem :  {MEM_TOTAL_MB:.1f} total,    412.8 free,   3120.5 used,   4404.1 buff/cache",
        f"MiB Swap:  {SWAP_TOTAL_MB:.1f} total,   2048.0 free,      0.0 used.   4478.2 avail Mem ",
        "",
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND",
    ]
    top = sorted(procs, key=lambda p: (float(p.get("cpu", 0)), float(p.get("mem", 0))), reverse=True)[:12]
    for p in top:
        head.append(f"{p['pid']:>7} {str(p['user'])[:8]:<9} 20   0 {int(p.get('vsz', 0)):>7} {int(p.get('rss', 0)):>6} {max(1, int(p.get('rss', 0)) // 3):>6} "
                    f"{str(p.get('stat', 'S'))[0]} {float(p.get('cpu', 0)):>5.1f} {float(p.get('mem', 0)):>5.1f} {p.get('time', '0:00'):>9}.00 {str(p['cmd']).split()[0][:15]}")
    return "\n".join(head)


# --------------------------------------------------------------------------------------------------------------
# memory / disk / network
# --------------------------------------------------------------------------------------------------------------


def render_free(flag: str, now: float) -> str:
    used = 3120 + int(40 * math.sin(now / 300.0))
    free = 412 - int(15 * math.sin(now / 300.0))
    cache = MEM_TOTAL_MB - used - free
    avail = MEM_TOTAL_MB - used + 400
    if "h" in flag:
        def h(mb: int) -> str:
            return f"{mb / 1024:.1f}Gi" if mb >= 1024 else f"{mb}Mi"
        return ("               total        used        free      shared  buff/cache   available\n"
                f"Mem:           {h(MEM_TOTAL_MB):>5}       {h(used):>5}       {h(free):>5}        {'48Mi':>5}       {h(cache):>5}       {h(avail):>5}\n"
                f"Swap:          {h(SWAP_TOTAL_MB):>5}          0B       {h(SWAP_TOTAL_MB):>5}")
    return ("               total        used        free      shared  buff/cache   available\n"
            f"Mem:           {MEM_TOTAL_MB:>5}       {used:>5}       {free:>5}          48       {cache:>5}       {avail:>5}\n"
            f"Swap:          {SWAP_TOTAL_MB:>5}           0       {SWAP_TOTAL_MB:>5}")


def render_df(human: bool) -> str:
    if human:
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "tmpfs           794M  1.2M  793M   1% /run\n"
                "/dev/sda2        78G   31G   44G  42% /\n"
                "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
                "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
                "/dev/sdb1       200G  118G   72G  63% /var/lib/postgresql\n"
                "/dev/sda1       512M  6.1M  506M   2% /boot/efi\n"
                "tmpfs           794M  4.0K  794M   1% /run/user/1000")
    return ("Filesystem     1K-blocks      Used Available Use% Mounted on\n"
            "tmpfs             812860      1228    811632   1% /run\n"
            "/dev/sda2       81632704  32411084  45086312  42% /\n"
            "tmpfs            4064296         0   4064296   0% /dev/shm\n"
            "tmpfs               5120         0      5120   0% /run/lock\n"
            "/dev/sdb1      209612800 123731968  75451392  63% /var/lib/postgresql\n"
            "/dev/sda1         523244      6244    517000   2% /boot/efi\n"
            "tmpfs             812856         4    812852   1% /run/user/1000")


def render_ip_addr() -> str:
    return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
            "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "       valid_lft forever preferred_lft forever\n"
            "2: ens160: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n"
            "    link/ether 00:50:56:a3:4c:1e brd ff:ff:ff:ff:ff:ff\n"
            f"    inet {HOST_IP}/22 brd 10.24.11.255 scope global ens160\n"
            "       valid_lft forever preferred_lft forever")


def render_ifconfig() -> str:
    return (f"ens160: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            f"        inet {HOST_IP}  netmask 255.255.252.0  broadcast 10.24.11.255\n"
            "        ether 00:50:56:a3:4c:1e  txqueuelen 1000  (Ethernet)\n"
            "        RX packets 184220931  bytes 143229874120 (143.2 GB)\n"
            "        RX errors 0  dropped 112  overruns 0  frame 0\n"
            "        TX packets 129384770  bytes 61840116622 (61.8 GB)\n"
            "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n"
            "        loop  txqueuelen 1000  (Local Loopback)\n"
            "        RX packets 9120442  bytes 1102331884 (1.1 GB)\n"
            "        TX packets 9120442  bytes 1102331884 (1.1 GB)")


_LISTENERS = [
    ("tcp", "0.0.0.0", 22, "sshd", 886),
    ("tcp", "0.0.0.0", 80, "nginx", 942),
    ("tcp", "0.0.0.0", 443, "nginx", 942),
    ("tcp", "0.0.0.0", 8443, "java", 1842),
    ("tcp", "127.0.0.1", 5432, "postgres", 1104),
    ("tcp", "127.0.0.53", 53, "systemd-resolve", 611),
    ("udp", "127.0.0.53", 53, "systemd-resolve", 611),
    ("udp", "10.24.8.12", 123, "chronyd", 702),
]


def render_netstat(show_proc: bool, is_root: bool) -> str:
    lines = ["Active Internet connections (only servers)",
             "Proto Recv-Q Send-Q Local Address           Foreign Address         State       " + ("PID/Program name" if show_proc else "")]
    for proto, addr, port, name, pid in _LISTENERS:
        state = "LISTEN" if proto == "tcp" else ""
        prog = (f"{pid}/{name}" if is_root else "-") if show_proc else ""
        lines.append(f"{proto:<5} {0:>6} {0:>6} {addr + ':' + str(port):<23} {'0.0.0.0:*':<23} {state:<11} {prog}".rstrip())
    return "\n".join(lines)


def render_ss(is_root: bool) -> str:
    lines = ["Netid State  Recv-Q Send-Q  Local Address:Port  Peer Address:Port Process"]
    for proto, addr, port, name, pid in _LISTENERS:
        state = "LISTEN" if proto == "tcp" else "UNCONN"
        proc = f'users:(("{name}",pid={pid},fd=3))' if is_root else ""
        lines.append(f"{proto:<5} {state:<6} {0:>6} {128 if proto == 'tcp' else 0:>6} {addr + ':' + str(port):>19} {'0.0.0.0:*':>14} {proc}".rstrip())
    return "\n".join(lines)


def render_uname(flags: str, hostname: str = HOSTNAME, kernel: str = KERNEL, build: str = KERNEL_BUILD) -> str:
    if not flags or flags == "-s":
        return "Linux"
    parts = {"s": "Linux", "n": hostname, "r": kernel, "v": build, "m": "x86_64", "p": "x86_64", "i": "x86_64", "o": "GNU/Linux"}
    letters = flags.lstrip("-")
    if "a" in letters:
        return f"Linux {hostname} {kernel} {build} x86_64 x86_64 x86_64 GNU/Linux"
    return " ".join(parts[c] for c in "snrvmpio" if c in letters) or "Linux"


def render_lscpu() -> str:
    return ("Architecture:                    x86_64\n"
            "CPU op-mode(s):                  32-bit, 64-bit\n"
            "Address sizes:                   45 bits physical, 48 bits virtual\n"
            "Byte Order:                      Little Endian\n"
            "CPU(s):                          4\n"
            "On-line CPU(s) list:             0-3\n"
            "Vendor ID:                       GenuineIntel\n"
            "Model name:                      Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz\n"
            "CPU family:                      6\n"
            "Model:                           85\n"
            "Thread(s) per core:              1\n"
            "Core(s) per socket:              1\n"
            "Socket(s):                       4\n"
            "Hypervisor vendor:               VMware\n"
            "Virtualization type:             full")


def render_lsb_release() -> str:
    return ("No LSB modules are available.\n"
            "Distributor ID:\tUbuntu\n"
            "Description:\tUbuntu 22.04.4 LTS\n"
            "Release:\t22.04\n"
            "Codename:\tjammy")
