"""Behavioural fingerprint of a session: coarse features hashed together. A weak, heuristic link between sessions."""
from __future__ import annotations

import hashlib
import re
import statistics
from typing import Any

LABEL = "likely the same operator, heuristic"
THRESHOLD = 0.85


def _cls(cmd: str) -> str:
    c = cmd.strip().split(" ")[0].lower() if cmd.strip() else ""
    if c in ("ls", "cd", "pwd", "find", "tree", "cat", "less", "head", "tail", "stat", "file"):
        return "fs"
    if c in ("whoami", "id", "uname", "hostname", "ps", "top", "env", "w", "who", "uptime", "df", "free", "ifconfig", "ip", "ss", "netstat"):
        return "sys"
    if c in ("sudo", "su", "passwd", "useradd", "usermod", "adduser", "crontab", "chmod", "chown"):
        return "priv"
    if c in ("curl", "wget", "scp", "nc", "ssh", "ping", "nmap", "rsync"):
        return "net"
    if c in ("psql", "mysql", "sqlite3", "pg_dump"):
        return "db"
    return "other"


def _shape(cmd: str) -> str:
    """Command with arguments reduced to a shape: name plus flag count plus whether it has a path."""
    parts = cmd.strip().split()
    if not parts:
        return ""
    flags = sum(1 for p in parts[1:] if p.startswith("-"))
    path = any("/" in p for p in parts[1:])
    return f"{parts[0].lower()}:{min(flags, 3)}{'p' if path else ''}"


def _gap_bucket(gaps_ms: list[float]) -> int:
    if not gaps_ms:
        return 0
    m = statistics.median(gaps_ms)
    for i, edge in enumerate((300, 1000, 3000, 8000, 20000, 60000)):
        if m < edge:
            return i + 1
    return 7


def features(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Coarse features from SHELL_CMD events (oldest first)."""
    cmds = [str(e.get("input") or "") for e in events if e.get("type") == "SHELL_CMD" and str(e.get("input") or "").strip()]
    gaps = [float(e["gap_ms"]) for e in events if e.get("type") == "SHELL_CMD" and e.get("gap_ms") is not None]
    mix: dict[str, int] = {}
    for c in cmds:
        k = _cls(c)
        mix[k] = mix.get(k, 0) + 1
    total = max(1, len(cmds))
    # Share of each class in steps of 25 %, so small differences do not change the hash.
    mix_q = {k: min(4, int(4 * v / total + 0.5)) for k, v in sorted(mix.items())}
    # Typos show up as a backspace/control character in what was typed or as a command that is not a real word.
    typo_free = not any(re.search(r"[\x08\x7f]", c) for c in cmds)
    return {
        "n": len(cmds),
        "mix": mix_q,
        "gap_bucket": _gap_bucket(gaps),
        "typo_free": typo_free,
        "first3": [_shape(c) for c in cmds[:3]],
    }


def _tokens(f: dict[str, Any]) -> set[str]:
    t = {f"mix:{k}={v}" for k, v in f["mix"].items()}
    t.add(f"gap:{f['gap_bucket']}")
    t.add(f"typo:{int(bool(f['typo_free']))}")
    t.update(f"first{i}:{s}" for i, s in enumerate(f["first3"]))
    return t


def fingerprint(events: list[dict[str, Any]]) -> dict[str, Any]:
    """{hash, features}. The hash is exact-match only; use similarity() for a graded comparison."""
    f = features(events)
    digest = hashlib.sha256(repr((sorted(f["mix"].items()), f["gap_bucket"], f["typo_free"], f["first3"])).encode()).hexdigest()[:16]
    return {"hash": digest, "features": f}


def similarity(a: dict[str, Any], b: dict[str, Any]) -> float:
    """0..1 token overlap (Jaccard) between two fingerprints. Fewer than 3 commands on either side gives 0."""
    fa, fb = a.get("features", a), b.get("features", b)
    if fa.get("n", 0) < 3 or fb.get("n", 0) < 3:
        return 0.0
    ta, tb = _tokens(fa), _tokens(fb)
    union = ta | tb
    return round(len(ta & tb) / len(union), 3) if union else 0.0


def returning_matches(own: dict[str, Any], others: list[tuple[str, dict[str, Any]]], threshold: float = THRESHOLD) -> list[dict[str, Any]]:
    """[{session_id, similarity}] best first, for fingerprints at or above the threshold."""
    out = [{"session_id": sid, "similarity": s} for sid, fp in others if (s := similarity(own, fp)) >= threshold]
    return sorted(out, key=lambda x: -x["similarity"])[:10]
