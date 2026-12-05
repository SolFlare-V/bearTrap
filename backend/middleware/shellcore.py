"""Shared types and helpers for the fake shell (state, results, formatting)."""
from __future__ import annotations

import fnmatch
import posixpath
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .vfs import Node, User, UserDb, Vfs

HOSTNAME = "prod-fin-srv-01"
PATH_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
ADMIN_SUDO_PASSWORD = "admin123"      # the weak password also accepted by the fake web portal (credential reuse)
SUDO_TTL_S = 15 * 60
MAX_OUTPUT = 64 * 1024

# NOPASSWD sudo rules of the `admin` account: (command path, argument glob). Everything else needs the password.
ADMIN_NOPASSWD_RULES: tuple[tuple[str, str], ...] = (
    ("/usr/bin/cat", "/opt/backups/*"),
    ("/usr/bin/systemctl", "status *"),
    ("/usr/bin/journalctl", "-u *"),
)

RESET = "\x1b[0m"
C_DIR, C_LINK, C_EXEC, C_ARCH = "\x1b[01;34m", "\x1b[01;36m", "\x1b[01;32m", "\x1b[01;31m"
_ARCHIVES = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".enc")


@dataclass
class Result:
    out: str = ""
    err: str = ""
    status: int = 0
    source: str = "CACHE"          # CACHE (built-in) | LLM | STATIC
    cls: str | None = None         # command-class override for the tarpit (LIGHT/MEDIUM/HEAVY)
    close: bool = False            # end the session
    llm: str | None = None         # provider that answered, when source == LLM


@dataclass
class ShellState:
    dm: Any
    world: Any
    session: dict[str, Any]
    user: User
    fs: Vfs
    users: UserDb
    origin: str
    tty: str
    login_ts: float
    base_user: User = field(init=False)
    cwd: str = "/"
    home: str = "/"
    prev_cwd: str | None = None
    vars: dict[str, str] = field(default_factory=dict)
    status: int = 0
    pending: dict[str, Any] | None = None
    sudo_until: float = 0.0
    root_stack: list[User] = field(default_factory=list)
    milestones: list[tuple[str, str, int]] = field(default_factory=list)
    llm_calls: int = 0
    command_count: int = 0
    steered: bool = False            # the one-time "backup job" broadcast has been shown
    seen_milestones: set[str] = field(default_factory=set)
    first_reply_done: bool = False
    recent: list[tuple[str, str]] = field(default_factory=list)   # (command, output) of the last few lines, for the LLM
    pid_counter: int = 24100
    stdout_tty: bool = True          # False while a command's output is piped/captured (disables ls colours)
    last_llm_provider: str | None = None
    notes: set[str] = field(default_factory=set)      # per-line flags such as "persistence"
    probe_info: str = ""                              # why the last line was flagged as an attempt to steer the model
    host: str = HOSTNAME                              # hostname of the emulated node the visitor is on (honeynet)
    node_id: str = HOSTNAME                           # honeynet node id (entry host unless the visitor used ssh)
    node_stack: list[dict[str, Any]] = field(default_factory=list)   # frames of the hosts the visitor came from
    root_world: Any = None                            # the visitor's own world (sh.world is a NodeWorld on a pivot host)

    def __post_init__(self) -> None:
        self.base_user = self.user
        if self.root_world is None:
            self.root_world = self.world
        self.cwd = self.user.home
        self.home = self.user.home

    # -- environment ---------------------------------------------------------------------------------------
    def lookup(self, name: str) -> str:
        if name == "?":
            return str(self.status)
        if name == "$":
            return "2417"
        if name in self.vars:
            return self.vars[name]
        env = {
            "HOME": self.home, "USER": self.user.name, "LOGNAME": self.user.name, "PWD": self.cwd,
            "SHELL": self.user.shell, "HOSTNAME": self.host, "TERM": "xterm-256color", "LANG": "en_US.UTF-8",
            "PATH": ":".join(PATH_DIRS), "OLDPWD": self.prev_cwd or "", "SHLVL": "1", "UID": str(self.user.uid),
            "MAIL": f"/var/mail/{self.user.name}",
        }
        return env.get(name, "")

    def environment(self) -> list[str]:
        names = ["SHELL", "PWD", "LOGNAME", "HOME", "LANG", "TERM", "USER", "SHLVL", "PATH", "MAIL"]
        out = [f"{n}={self.lookup(n)}" for n in names]
        out.insert(3, f"SSH_CLIENT={self.origin} 51822 22")
        out.insert(4, f"SSH_CONNECTION={self.origin} 51822 10.24.8.12 22")
        out.insert(5, f"SSH_TTY=/dev/{self.tty}")
        out.insert(6, "XDG_SESSION_ID=2814")
        out.insert(7, "XDG_RUNTIME_DIR=/run/user/1000")
        out.append("_=/usr/bin/env")
        out.extend(f"{k}={v}" for k, v in sorted(self.vars.items()))
        return out

    # -- convenience ---------------------------------------------------------------------------------------
    def resolve(self, path: str, *, follow: bool = True) -> Node | None:
        return self.fs.resolve(path, self.cwd, self.home, follow_last=follow)

    def milestone(self, kind: str, detail: str, points: int) -> None:
        self.milestones.append((kind, detail, points))

    @property
    def prompt(self) -> str:
        shown = self.cwd
        if shown == self.home:
            shown = "~"
        elif self.home != "/" and shown.startswith(self.home + "/"):
            shown = "~" + shown[len(self.home):]
        sign = "#" if self.user.is_root else "$"
        return f"{self.user.name}@{self.host}:{shown}{sign} "


# --------------------------------------------------------------------------------------------------------------
# formatting helpers
# --------------------------------------------------------------------------------------------------------------


def human_size(n: int) -> str:
    if n < 1024:
        return str(n)
    size = float(n)
    for unit in ("K", "M", "G", "T"):
        size /= 1024.0
        if size < 1024 or unit == "T":
            return f"{size:.1f}{unit}" if size < 10 else f"{int(size + 0.5)}{unit}"
    return str(n)


def ls_date(mt: int, now: float) -> str:
    d = datetime.fromtimestamp(mt, tz=timezone.utc)
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    if abs(now - mt) < 182 * 86400:
        return f"{months[d.month - 1]} {d.day:2d} {d:%H:%M}"
    return f"{months[d.month - 1]} {d.day:2d}  {d.year}"


def colorize(node: Node, text: str, color: bool) -> str:
    if not color:
        return text
    if node.is_dir:
        return f"{C_DIR}{text}{RESET}"
    if node.is_link:
        return f"{C_LINK}{text}{RESET}"
    if node.m & 0o111:
        return f"{C_EXEC}{text}{RESET}"
    if text.lower().endswith(_ARCHIVES):
        return f"{C_ARCH}{text}{RESET}"
    return text


def columns(names: list[tuple[str, int]], width: int = 80) -> list[str]:
    """Lay out (display_text, visible_length) pairs in column-major order like ls does."""
    if not names:
        return []
    longest = max(v for _t, v in names) + 2
    cols = max(1, width // longest)
    rows = -(-len(names) // cols)
    lines = []
    for r in range(rows):
        cells = []
        for c in range(cols):
            idx = c * rows + r
            if idx < len(names):
                text, vis = names[idx]
                last = (c + 1) * rows + r >= len(names)
                cells.append(text if last else text + " " * (longest - vis))
        lines.append("".join(cells).rstrip())
    return lines


def sudo_rule_allows(argv: list[str]) -> bool:
    """Does one of admin's NOPASSWD rules permit `argv` (already glob-expanded)?"""
    if not argv:
        return False
    cmd = argv[0] if argv[0].startswith("/") else None
    if cmd is None:
        for d in PATH_DIRS:
            cand = posixpath.join(d, argv[0])
            if any(cand == r[0] for r in ADMIN_NOPASSWD_RULES):
                cmd = cand
                break
    if cmd is None:
        return False
    args = argv[1:]
    for rule_cmd, glob in ADMIN_NOPASSWD_RULES:
        if cmd != rule_cmd:
            continue
        if any(".." in a for a in args):
            return False
        if rule_cmd == "/usr/bin/cat":
            if len(args) == 1 and fnmatch.fnmatchcase(args[0], glob):
                return True
        elif fnmatch.fnmatchcase(" ".join(args), glob):
            return True
    return False


def clip(text: str, limit: int = MAX_OUTPUT) -> str:
    return text if len(text) <= limit else text[:limit] + "\n"


def now_ts() -> float:
    return time.time()
