"""Sunk-Cost Tarpit (Module 2): realistic, class-based delays.

Real servers are not evenly slow. Quick commands answer immediately; only work that is genuinely slow on a
real machine (searching the whole disk, database queries, network fetches, package tools) takes time. Depth
(the attacker's real progress, see milestones) makes the heavy work drag a little more and bad moments a little
more likely, but nothing ever exceeds MAX_DELAY_S so a client timeout cannot end the session.

classify(argv)       -> "LIGHT" | "MEDIUM" | "HEAVY"
plan_delay(...)      -> Delay(seconds, bad_moment)   (pure function, injectable RNG: easy to test)
"""
from __future__ import annotations

import os
import random
from dataclasses import dataclass

LIGHT, MEDIUM, HEAVY = "LIGHT", "MEDIUM", "HEAVY"

MAX_DELAY_S = 4.0
LIGHT_JITTER_S = (0.02, 0.06)
MEDIUM_BASE_S = (0.3, 1.2)
HEAVY_BASE_S = (1.2, 2.6)
FIRST_REPLY_EXTRA_S = (0.4, 1.2)
BAD_MOMENT_EXTRA_S = (0.8, 2.0)
BAD_MOMENT_MAX_P = 0.10
# Scripts and scanners are slowed harder, because every second they wait is a second they are not attacking anything else.
# A person is never slowed beyond what a real server would take (a slow trap tells a human it is a trap).
BOT_SCALE = 2.0
BOT_MAX_DELAY_S = 7.0
BOT_LIGHT_JITTER_S = (0.15, 0.45)
BOT_ACTOR = "AUTOMATED_BOT"

# Commands that are slow on a real server.
_HEAVY = frozenset({
    "find", "locate", "updatedb", "du", "tar", "zip", "unzip", "gzip", "gunzip", "bzip2", "xz", "7z",
    "psql", "mysql", "mariadb", "mongo", "mongosh", "redis-cli", "sqlite3",
    "curl", "wget", "ping", "traceroute", "nslookup", "dig", "host", "nmap", "nc", "ncat", "telnet",
    "ssh", "scp", "sftp", "rsync", "git", "pip", "pip3", "npm", "apt", "apt-get", "dpkg", "snap",
    "yum", "make", "gcc", "python", "python3", "perl", "ruby", "node", "java", "dd", "sudo-fail",
})
_MEDIUM = frozenset({
    "ps", "top", "htop", "netstat", "ss", "lsof", "journalctl", "systemctl", "service", "dmesg", "history",
    "df", "mount", "lsblk", "lscpu", "lspci", "ip", "ifconfig", "last", "lastlog", "who", "w", "stat",
    "file", "less", "more", "tree", "diff", "sort", "uniq", "wc", "md5sum", "sha256sum", "sha1sum",
    "crontab", "free", "uptime", "env", "printenv", "ls", "cat", "head", "tail", "grep",
})
# Light even though they are in _MEDIUM when used on small inputs; see classify().
_LIGHT_WHEN_SIMPLE = frozenset({"ls", "cat", "head", "tail", "grep", "stat", "file", "wc", "sort", "uniq",
                                "w", "who", "uptime", "free", "env", "printenv", "ip", "ifconfig", "history", "df"})


@dataclass(frozen=True)
class Delay:
    seconds: float
    bad_moment: bool = False


def _strip_wrappers(argv: list[str]) -> list[str]:
    """Look through `sudo`, `time`, `nohup`, `env X=Y` to the real command."""
    i = 0
    while i < len(argv):
        w = os.path.basename(argv[i])
        if w in ("sudo", "time", "nohup", "nice", "timeout", "stdbuf", "env"):
            i += 1
            while i < len(argv) and (argv[i].startswith("-") or "=" in argv[i] or argv[i].isdigit()):
                i += 1
            continue
        break
    return argv[i:]


def classify(argv: list[str], *, big_output: bool = False) -> str:
    """Classify one simple command (already split into words)."""
    argv = _strip_wrappers(argv)
    if not argv:
        return LIGHT
    name = os.path.basename(argv[0])
    args = argv[1:]
    flags = "".join(a for a in args if a.startswith("-"))

    if name == "find":
        return HEAVY
    if name in ("grep", "egrep", "fgrep") and any(f in flags for f in ("r", "R")):
        return HEAVY
    if name == "ls" and ("R" in flags):
        return MEDIUM
    if name == "du":
        return HEAVY
    if name in ("tail", "less", "more") and any(a in ("-f", "-F") for a in args):
        return MEDIUM
    if name in _HEAVY:
        return HEAVY
    if name in _LIGHT_WHEN_SIMPLE:
        return MEDIUM if big_output else LIGHT
    if name in _MEDIUM:
        return MEDIUM
    return LIGHT


def bad_moment_probability(depth: int) -> float:
    return min(BAD_MOMENT_MAX_P, 0.02 + 0.001 * max(0, depth))


def plan_delay(command_class: str, depth: int, *, first_reply: bool = False, rng: random.Random | None = None,
               actor: str | None = None) -> Delay:
    """How long the decoy should take to answer, independent of how fast we actually computed the answer."""
    r = rng or random
    depth = max(0, depth)
    extra = r.uniform(*FIRST_REPLY_EXTRA_S) if first_reply else 0.0
    bot = actor == BOT_ACTOR
    cap = BOT_MAX_DELAY_S if bot else MAX_DELAY_S

    if command_class == LIGHT:
        return Delay(min(cap, r.uniform(*(BOT_LIGHT_JITTER_S if bot else LIGHT_JITTER_S)) + extra))

    scale = (1.0 + depth / 50.0) * (BOT_SCALE if bot else 1.0)
    base = r.uniform(*(HEAVY_BASE_S if command_class == HEAVY else MEDIUM_BASE_S)) * scale
    bad = r.random() < bad_moment_probability(depth)
    if bad:
        base += r.uniform(*BAD_MOMENT_EXTRA_S)
    return Delay(min(cap, base + extra), bad)
