"""Hostile-address list for the Fincore gateway (real server -> honeynet routing).

The gateway (fincore/gateway/nginx.conf) proxies a client to the honeynet portal when its address is in
`fincore_hostile.conf`. This module owns that list. It is deliberately small and conservative:

1. Only HIGH-CONFIDENCE sources can add an address: a bait-path hit or a honeytoken use. Anything else is refused.
2. Private, loopback, link-local, multicast, reserved, CGNAT and IPv4-mapped addresses are NEVER accepted
   (the same rule as the vaccine rules, plus the sidecar `fincore/gateway/reload_watcher.sh` refuses them again).
3. Routing a client away from the real server is a real-server action, so entries start PENDING and only a
   logged-in defender can approve them. FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE (default off) auto-approves the
   zero-false-positive signals only.
4. Entries expire (pending ones too) and a defender can remove one at any time; removal sends the address
   straight back to the real server on the next reload.
5. State is a JSON file on the shared volume (written atomically). The gateway never reads it; it reads the
   candidate `fincore_hostile.conf.new`, which the sidecar validates, installs and applies.

No database, no migration, no other backend module is touched.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from typing import Any, Callable

log = logging.getLogger("beartrap.fincore")

# Zero-false-positive signals: a real user never requests a bait path and never holds a planted honeytoken.
SOURCES = ("bait_path", "honeytoken")
AUTO_APPROVE_SOURCES = frozenset(SOURCES)

STATE_FILE = "fincore_state.json"
CANDIDATE_TMP = "fincore_hostile.conf.tmp"
CANDIDATE = "fincore_hostile.conf.new"
RESULT_FILE = "fincore_result.json"

DEFAULT_TTL_S = 6 * 3600          # approved entry lifetime (renewed by further hits)
DEFAULT_PENDING_TTL_S = 24 * 3600  # an unapproved entry is dropped after this
MAX_ENTRIES = 500
MAX_DETAIL = 120

# Exact line grammar mirrored from fincore/gateway/reload_watcher.sh
_V4 = r"([0-9]{1,3}\.){3}[0-9]{1,3}"
_V6 = r"[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}"
GRAMMAR_RE = re.compile(rf"^(#.*|({_V4}|{_V6}) 1;)$")
_ID_LINE_RE = re.compile(r"^# id: [A-Za-z0-9-]{1,64}$")
_DETAIL_BAD = re.compile(r"[^A-Za-z0-9 ._/:@=%+()\-]")


def validate_ip(raw: Any) -> str:
    """Return the normalised single host address, or raise ValueError saying why it is refused."""
    if not isinstance(raw, str):
        raise ValueError("address must be text")
    text = raw.strip()
    if not text or len(text) > 45 or "/" in text or any(c.isspace() for c in text):
        raise ValueError("address must be a single IPv4 or IPv6 host address")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise ValueError("not a valid IP address") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        raise ValueError("IPv4-mapped IPv6 addresses are refused")
    if not addr.is_global or addr.is_multicast:
        raise ValueError("private, loopback, link-local and reserved addresses are never routed to the honeynet")
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        raise ValueError("shared (CGNAT) addresses are never routed to the honeynet")
    return str(addr)


def clean_detail(raw: Any) -> str:
    return _DETAIL_BAD.sub("", str(raw or ""))[:MAX_DETAIL].strip()


def render_conf(entries: list[dict[str, Any]], request_id: str) -> str:
    """The gateway's geo include: `# id:` first line, then one `<ip> 1;` per approved entry."""
    lines = [f"# id: {request_id}", "# managed by the BearTrap fincore router"]
    lines += [f"{e['ip']} 1;" for e in entries]
    return "\n".join(lines) + "\n"


def validate_conf(text: str) -> bool:
    """Same checks as the sidecar: id line, grammar, and no private address."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines or not _ID_LINE_RE.match(lines[0]):
        return False
    for ln in lines:
        if not GRAMMAR_RE.match(ln):
            return False
        if not ln.startswith("#"):
            try:
                validate_ip(ln.split(" ", 1)[0])
            except ValueError:
                return False
    return True


class FincoreRouter:
    def __init__(
        self,
        exchange_dir: str,
        *,
        auto_route: bool = False,
        ttl_s: int = DEFAULT_TTL_S,
        pending_ttl_s: int = DEFAULT_PENDING_TTL_S,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.dir = exchange_dir
        self.auto_route = auto_route
        self.ttl_s = max(60, int(ttl_s))
        self.pending_ttl_s = max(60, int(pending_ttl_s))
        self._clock = clock
        self._lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        self._last_published: str | None = None

    # ------------------------------------------------------------------ storage

    def _path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            with open(self._path(STATE_FILE), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (FileNotFoundError, ValueError, OSError):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for ip, e in (data.get("entries") or {}).items():
            try:
                validate_ip(ip)
            except ValueError:
                continue  # a hand-edited or corrupt state can never push a bad address to the gateway
            if isinstance(e, dict) and e.get("status") in ("pending", "approved"):
                out[ip] = e
        return out

    def _save(self, entries: dict[str, dict[str, Any]]) -> None:
        os.makedirs(self.dir, exist_ok=True)
        tmp = self._path(STATE_FILE + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"entries": entries}, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, self._path(STATE_FILE))

    def _expire(self, entries: dict[str, dict[str, Any]]) -> bool:
        now = self._clock()
        dead = [ip for ip, e in entries.items() if float(e.get("expires_at", 0)) <= now]
        for ip in dead:
            del entries[ip]
        return bool(dead)

    def _publish(self, entries: dict[str, dict[str, Any]], *, force: bool = False) -> None:
        """Write the complete approved set as the gateway candidate (atomic), only when it changed."""
        approved = sorted((e for e in entries.values() if e["status"] == "approved"), key=lambda e: e["ip"])
        key = "\n".join(e["ip"] for e in approved)
        if not force and key == self._last_published:
            return
        text = render_conf(approved, "fc-" + secrets.token_hex(8))
        if not validate_conf(text):  # belt and braces: never hand the sidecar something it would reject
            log.error("fincore: refusing to publish an invalid hostile list")
            return
        os.makedirs(self.dir, exist_ok=True)
        tmp = self._path(CANDIDATE_TMP)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, self._path(CANDIDATE))
        self._last_published = key

    # ------------------------------------------------------------------ operations

    async def report(self, ip: Any, source: str, detail: str = "") -> dict[str, Any] | None:
        """Hook for detectors. Never raises: a refused or failed report simply returns None."""
        try:
            return await self.add(ip, source, detail)
        except ValueError as exc:
            log.info("fincore: report ignored (%s)", exc)
        except Exception:
            log.warning("fincore: report failed", exc_info=True)
        return None

    async def add(self, ip: Any, source: str, detail: str = "") -> dict[str, Any]:
        if source not in SOURCES:
            raise ValueError(f"source must be one of {', '.join(SOURCES)} (high-confidence signals only)")
        host = validate_ip(ip)
        now = self._clock()
        async with self._lock:
            entries = self._load()
            self._expire(entries)
            existing = entries.get(host)
            if existing is None and len(entries) >= MAX_ENTRIES:
                raise ValueError("hostile list is full")
            auto = self.auto_route and source in AUTO_APPROVE_SOURCES
            entry = existing or {"ip": host, "source": source, "detail": "", "status": "pending", "hits": 0,
                                 "created_at": now, "approved_at": None, "approved_by": None}
            entry["hits"] = int(entry.get("hits", 0)) + 1
            entry["detail"] = clean_detail(detail) or entry.get("detail", "")
            entry["updated_at"] = now
            if auto and entry["status"] == "pending":
                entry.update(status="approved", approved_at=now, approved_by="auto (high-confidence signal)")
            ttl = self.ttl_s if entry["status"] == "approved" else self.pending_ttl_s
            entry["expires_at"] = now + ttl
            entries[host] = entry
            self._save(entries)
            self._publish(entries)
            return dict(entry)

    async def approve(self, ip: Any, by: str = "defender") -> dict[str, Any] | None:
        host = validate_ip(ip)
        now = self._clock()
        async with self._lock:
            entries = self._load()
            expired = self._expire(entries)
            entry = entries.get(host)
            if entry is None:
                if expired:
                    self._save(entries)
                    self._publish(entries)
                return None
            entry.update(status="approved", approved_at=now, approved_by=clean_detail(by) or "defender",
                         expires_at=now + self.ttl_s)
            self._save(entries)
            self._publish(entries)
            return dict(entry)

    async def remove(self, ip: Any) -> bool:
        """Operator override: the address goes back to the real server once the sidecar reloads."""
        host = validate_ip(ip)
        async with self._lock:
            entries = self._load()
            self._expire(entries)
            gone = entries.pop(host, None) is not None
            self._save(entries)
            self._publish(entries)
            return gone

    async def sweep(self) -> None:
        async with self._lock:
            entries = self._load()
            if self._expire(entries):
                self._save(entries)
            self._publish(entries)

    async def status(self) -> dict[str, Any]:
        async with self._lock:
            entries = self._load()
            if self._expire(entries):
                self._save(entries)
                self._publish(entries)
        rows = sorted(entries.values(), key=lambda e: (e["status"] != "pending", -float(e.get("updated_at", 0))))
        return {
            "entries": rows,
            "pending": sum(1 for e in rows if e["status"] == "pending"),
            "approved": sum(1 for e in rows if e["status"] == "approved"),
            "auto_route": self.auto_route,
            "sources": list(SOURCES),
            "ttl_s": self.ttl_s,
            "pending_ttl_s": self.pending_ttl_s,
            "gateway": self._gateway_result(),
        }

    def _gateway_result(self) -> dict[str, Any] | None:
        try:
            with open(self._path(RESULT_FILE), "r", encoding="utf-8") as f:
                r = json.load(f)
            return {"status": str(r.get("status", "")), "message": str(r.get("message", ""))[:200], "ts": r.get("ts")}
        except (FileNotFoundError, ValueError, OSError):
            return None

    # ------------------------------------------------------------------ expiry sweeper

    def start_sweeper(self, interval_s: float = 60.0) -> None:
        async def loop() -> None:
            while True:
                try:
                    await self.sweep()  # first pass at start-up also clears stale entries left in the live list
                    await asyncio.sleep(interval_s)
                except asyncio.CancelledError:
                    return
                except Exception:
                    log.warning("fincore sweeper error", exc_info=True)

        self._task = asyncio.create_task(loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            self._task = None
