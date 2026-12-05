"""Live Session Profiler & MITRE ATT&CK Mapper (Module 5).

Classifies sessions heuristically as AUTOMATED_BOT, HUMAN_OPERATOR, or UNKNOWN
with a confidence percentage (0-100), and maps commands/events to MITRE ATT&CK
techniques using a curated dictionary with an optional cached LLM fallback.

The User-Agent is only a hint. Behaviour (timing, typos, scripted payloads) decides once enough events exist, so a
person driving curl or Burp is labelled "human, tool-assisted" rather than "bot". Everything here is a heuristic.
"""
from __future__ import annotations

import json
import logging
import os
import re
import statistics
from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

log = logging.getLogger("beartrap.profiler")

DEFAULT_MITRE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "mitre_map.json")

_BOT_UA_RE = re.compile(
    r"(sqlmap|nikto|nmap|masscan|hydra|ffuf|gobuster|dirb|dirbuster|wfuzz|nuclei|"
    r"curl/|wget/|python-requests|python-urllib|httpx|aiohttp|go-http-client|"
    r"java/|libwww-perl|scrapy|zgrab|burp|acunetix|nessus)",
    re.IGNORECASE,
)

_TYPO_TOKENS = frozenset({
    "sl", "cd..", "whoaim", "whami", "ls-la", "claer", "cler", "exi", "exti",
    "pws", "catt", "suod", "grpe", "fnd", "pyhton", "pytohn", "cta", "hosname",
})

_WRAPPER_CMDS = frozenset({"sudo", "time", "nohup", "nice", "timeout", "env", "command"})


# Events that are not attacker input: dashboard actions and the engine's own derived markers.
NON_ACTOR_TYPES = frozenset({"DEFENDER_ACTION", "MILESTONE", "PERSISTENCE", "CRED_USE", "CANARY_HIT"})
# The portal page fetches this by itself on load; it says nothing about who is behind the keyboard.
_PORTAL_AUTO_INPUTS = ("GET /api/v1/console/overview",)
MIN_EVENTS = 5
MAX_GAP_MS = 10 * 60 * 1000  # a longer pause is a break, not a typing rhythm


@dataclass(frozen=True)
class ProfileResult:
    actor: str          # UNKNOWN | AUTOMATED_BOT | HUMAN_OPERATOR (the stored values; the schema allows only these)
    confidence: int     # 0..100
    reason: str
    median_gap_ms: int | None = None
    typos: int = 0
    tool_assisted: bool = False  # a human whose requests carry a scanner/tool User-Agent

    @property
    def label(self) -> str:
        if self.actor == "HUMAN_OPERATOR":
            return "Human, tool-assisted" if self.tool_assisted else "Human operator"
        if self.actor == "AUTOMATED_BOT":
            return "Automated bot"
        return "Not classified yet"

    def as_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["label"] = self.label
        return out


def is_actor_event(event: dict[str, Any]) -> bool:
    """True for events that reflect what the visitor did (not defender actions, derived markers or portal self-requests)."""
    if event.get("type") in NON_ACTOR_TYPES:
        return False
    if event.get("type") == "HTTP_PROBE" and str(event.get("input") or "").strip() in _PORTAL_AUTO_INPUTS:
        return False
    return True


def _ts_ms(value: Any) -> float | None:
    if isinstance(value, datetime):
        return value.timestamp() * 1000
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000
        except ValueError:
            return None
    return None


def think_gaps(events: list[dict[str, Any]]) -> list[int]:
    """Gaps in ms between consecutive visitor events, measured after the previous reply was delivered, so the tarpit
    delay we added is not counted as the visitor's own typing time. Falls back to the stored gap_ms."""
    gaps: list[int] = []
    prev: dict[str, Any] | None = None
    for ev in events:
        if prev is not None:
            prev_delay = float(prev.get("delay_ms") or 0)
            a, b = _ts_ms(prev.get("created_at")), _ts_ms(ev.get("created_at"))
            gap: float | None = None
            if a is not None and b is not None:
                gap = b - a - prev_delay
            elif ev.get("gap_ms") is not None:
                gap = float(ev["gap_ms"]) - prev_delay
            if gap is not None and 0 <= gap <= MAX_GAP_MS:
                gaps.append(int(gap))
        prev = ev
    return gaps


def _count_typos(inputs: list[str]) -> int:
    hits = 0
    for raw in inputs:
        tok = (raw or "").strip().split(" ", 1)[0].lower()
        if tok in _TYPO_TOKENS:
            hits += 1
    return hits


def _is_scripted_line(raw: str) -> bool:
    s = (raw or "").strip()
    if not s:
        return False
    # Multi-command one-liners typical of bots/scanners
    return s.count(";") >= 2 or s.count("&&") >= 2 or "/dev/tcp/" in s or "curl " in s and "| sh" in s


def classify_session(events: list[dict[str, Any]], user_agent: str | None = None) -> ProfileResult:
    """Heuristic bot-vs-human classifier over visitor events and the User-Agent (a hint only).

    Until MIN_EVENTS visitor events exist the result is low confidence; after that behaviour decides, and a tool
    User-Agent with human behaviour is reported as a tool-assisted human.
    """
    ua = (user_agent or "").strip()
    ua_match = _BOT_UA_RE.search(ua)
    actor_events = [e for e in events if is_actor_event(e)]
    n = len(actor_events)
    gaps = think_gaps(actor_events)
    inputs = [str(e.get("input") or "") for e in actor_events]
    typos = _count_typos(inputs)
    scripted = sum(1 for inp in inputs if _is_scripted_line(inp))
    med_gap = int(statistics.median(gaps)) if gaps else None

    if n < MIN_EVENTS:
        if ua_match:
            return ProfileResult(
                "AUTOMATED_BOT", min(70, 55 + n * 3),
                f"Tool User-Agent ({ua_match.group(1)}); waiting for behaviour ({n}/{MIN_EVENTS} events)", med_gap, typos,
            )
        return ProfileResult("UNKNOWN", min(40, n * 8), f"Collecting samples ({n}/{MIN_EVENTS} events)", med_gap, typos)

    bot_score = 0
    human_score = 0
    reasons: list[str] = []

    if gaps:
        med = statistics.median(gaps)
        stdev = statistics.pstdev(gaps) if len(gaps) >= 2 else 0.0
        fast_frac = sum(1 for g in gaps if g < 220) / len(gaps)
        if med < 200 and stdev < 250:
            bot_score += 55
            reasons.append(f"rapid uniform cadence (median {int(med)} ms)")
        elif med < 350 and fast_frac >= 0.6:
            bot_score += 45
            reasons.append(f"burst timing (median {int(med)} ms)")
        elif med >= 800:
            human_score += 45
            reasons.append(f"human think-time cadence (median {int(med)} ms)")
        elif med >= 450 and stdev >= 200:
            human_score += 30
            reasons.append(f"variable interactive cadence (median {int(med)} ms)")

        if stdev >= 350 and med >= 400:
            human_score += 15

    if typos > 0:
        human_score += min(35, 20 + typos * 10)
        reasons.append(f"{typos} command typo(s)")

    if scripted >= 2:
        bot_score += 30
        reasons.append("chained automation payloads")

    if any(e.get("type") == "FILE_DOWNLOAD" for e in actor_events):
        human_score += 10

    if ua_match:
        bot_score += 20
        reasons.append(f"tool User-Agent ({ua_match.group(1)}), a hint only")
    elif "mozilla/" in ua.lower():
        human_score += 10

    diff = abs(bot_score - human_score)
    if bot_score > human_score and bot_score >= 35:
        conf = max(55, min(97, 55 + diff))
        return ProfileResult("AUTOMATED_BOT", conf, "; ".join(reasons) or "Automated timing signature", med_gap, typos)
    if human_score > bot_score and human_score >= 30:
        conf = max(55, min(96, 55 + diff))
        return ProfileResult(
            "HUMAN_OPERATOR", conf, "; ".join(reasons) or "Interactive human cadence", med_gap, typos,
            tool_assisted=bool(ua_match),
        )
    if ua_match:
        return ProfileResult("AUTOMATED_BOT", 55, "; ".join(reasons) or "Tool User-Agent, no human signals", med_gap, typos)
    return ProfileResult("UNKNOWN", 45, "Mixed or inconclusive signals", med_gap, typos)


class MitreMapper:
    """Dictionary + regex MITRE ATT&CK mapper with bounded cache for LLM fallback."""

    def __init__(self, map_path: str = DEFAULT_MITRE_PATH) -> None:
        with open(map_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.commands: dict[str, dict[str, str]] = data.get("commands", {})
        self.patterns: list[tuple[re.Pattern[str], str, str]] = [
            (re.compile(p["regex"], re.IGNORECASE), p["id"], p["name"])
            for p in data.get("patterns", [])
        ]
        self.events: dict[str, dict[str, str]] = data.get("events", {})
        self._llm_cache: OrderedDict[str, tuple[str, str]] = OrderedDict()

    @staticmethod
    def _extract_cmd_name(command_line: str) -> str | None:
        # Take the first non-wrapper token of the command
        line = (command_line or "").strip()
        if not line:
            return None
        # Split on shell separators to inspect the first segment first
        seg = re.split(r"\s*(?:&&|\|\||;|\|)\s*", line, maxsplit=1)[0].strip()
        tokens = seg.split()
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if "=" in tok and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                i += 1
                continue
            base = os.path.basename(tok).lower()
            if base in _WRAPPER_CMDS:
                i += 1
                while i < len(tokens) and tokens[i].startswith("-"):
                    i += 1
                continue
            return base
        return None

    def map_static(self, event_type: str, input_payload: str) -> tuple[str | None, str | None]:
        """Deterministic lookup without network/LLM calls."""
        text = (input_payload or "").strip()
        if event_type == "LOGIN_ATTEMPT":
            low = text.lower()
            if re.search(r"union\s+select|1\s*=\s*1|'\s*or\s*|--\s*$", low):
                ev = self.events.get("LOGIN_ATTEMPT_SQLI", {})
                return ev.get("id"), ev.get("name")
            ev = self.events.get("LOGIN_ATTEMPT_BRUTE", {})
            return ev.get("id"), ev.get("name")

        # Pattern rules take precedence over generic command names (e.g. `cat /etc/passwd` -> T1087.001)
        for rx, mid, mname in self.patterns:
            if rx.search(text):
                return mid, mname

        if event_type == "SHELL_CMD":
            cmd = self._extract_cmd_name(text)
            if cmd and cmd in self.commands:
                entry = self.commands[cmd]
                return entry["id"], entry["name"]
            return None, None

        ev = self.events.get(event_type)
        if ev:
            return ev.get("id"), ev.get("name")
        return None, None

    async def map_event(
        self,
        event_type: str,
        input_payload: str,
        router: Any = None,
    ) -> tuple[str | None, str | None]:
        mid, mname = self.map_static(event_type, input_payload)
        if mid:
            return mid, mname
        if event_type != "SHELL_CMD" or not input_payload.strip():
            return None, None

        cmd = self._extract_cmd_name(input_payload) or input_payload.strip().split()[0][:40]
        if cmd in self._llm_cache:
            self._llm_cache.move_to_end(cmd)
            return self._llm_cache[cmd]

        if router is not None:
            try:
                sys_p = (
                    "Map the Linux shell command to one MITRE ATT&CK technique ID and name. "
                    "Reply with ONLY JSON: {\"id\":\"T1082\",\"name\":\"System Information Discovery\"}."
                )
                res = await router.generate(sys_p, f"Command: {input_payload[:160]}", max_tokens=60, temperature=0.0)
                m = re.search(r"\{\s*\"id\"\s*:\s*\"(T\d{4}(?:\.\d{3})?)\"\s*,\s*\"name\"\s*:\s*\"([^\"]{3,80})\"", res.text)
                if m:
                    pair = (m.group(1), m.group(2))
                    if len(self._llm_cache) >= 500:
                        self._llm_cache.popitem(last=False)
                    self._llm_cache[cmd] = pair
                    return pair
            except Exception:
                pass

        return "T1059.004", "Command and Scripting Interpreter: Unix Shell"


def compute_verdict(
    events: list[dict[str, Any]],
    milestones: list[dict[str, Any]],
    canaries: list[dict[str, Any]],
    rules: list[dict[str, Any]],
) -> str:
    """Compute BENIGN | SUSPICIOUS | MALICIOUS verdict for the session dossier."""
    if any(c.get("triggered") for c in canaries):
        return "MALICIOUS"
    if rules:
        return "MALICIOUS"
    if any(m.get("kind") in ("PRIV_ESC", "PERSISTENCE", "CRED_USED", "BAIT_OPENED") for m in milestones):
        return "MALICIOUS"
    if any(e.get("type") in ("PERSISTENCE", "CRED_USE", "CANARY_HIT") for e in events):
        return "MALICIOUS"
    if len(events) >= 2 or milestones:
        return "SUSPICIOUS"
    return "BENIGN"

