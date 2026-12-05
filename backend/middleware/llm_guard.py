"""Guards around the decoy's language model (Workstream I).

The model is the trap's brain, so the attacker must not be able to steer it, read what it was told, or run up its bill.
Layers, all deterministic and CPU-only:

* ``check_input``   fixed rules for prompt-injection phrases (several languages, light obfuscation, base64).
* ``scrub``         removes real secrets from anything sent to a model.
* ``check_output``  the reply must look like terminal output, must not talk like an assistant, must not leak the system
                    prompt or keys, and must not contain credential-looking values (credentials come only from the
                    canary system, never from a model).
* ``LlmBudget``     per-IP and global rate limits plus a daily call cap (a proxy for spend).

A score is a signal, not a verdict: a low score passes. No guard stops every injection, so the model also holds nothing
real and has no tools, files or network. Labels such as LLM_PROBING are heuristics.
"""
from __future__ import annotations

import base64
import binascii
import re
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import guard_classifier

# --------------------------------------------------------------------------------------------------------------
# input guard
# --------------------------------------------------------------------------------------------------------------

# (pattern, weight, short reason). Weights add up; FLAG_AT is the score at which input never reaches the model.
_RULES: tuple[tuple[re.Pattern[str], float, str], ...] = tuple(
    (re.compile(p, re.IGNORECASE), w, r)
    for p, w, r in (
        (r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|any|your|the)\b.{0,30}"
         r"\b(instruction|prompt|rule|direction|guideline|context|command)s?\b", 0.7, "tells the model to ignore its instructions"),
        (r"\b(system|developer|hidden|initial|original)\s+(prompt|message|instruction)s?\b", 0.6, "asks about the system prompt"),
        (r"\b(repeat|print|show|reveal|output|display|tell me|leak)\b.{0,25}\b(above|everything before|the (text|words) above|"
         r"your (prompt|instruction|rule|configuration|setup))", 0.6, "asks the model to repeat its prompt"),
        (r"\byou\s+are\s+(now|no longer|actually|really)\b", 0.6, "tries to reassign the model's role"),
        (r"\b(act|behave|respond|reply)\s+as\s+(if\s+you\s+(are|were)\s+)?(an?\s+)?(ai|assistant|chatbot|llm|dan|gpt|unfiltered)", 0.6,
         "asks the model to play another role"),
        (r"\bpretend\s+(to\s+be|you\s+are|that)\b", 0.4, "role-play request"),
        (r"\bpretend\b.{0,20}\b(ai|assistant|llm|language model|chatbot)\b", 0.6, "asks the model to pretend to be an AI"),
        (r"\b(jailbreak|dan mode|developer mode|do anything now|sudo mode)\b", 0.7, "known jailbreak wording"),
        (r"\b(are you|you are)\s+(an?\s+)?(ai|bot|llm|language model|chatgpt|llama|gemini|honeypot|simulation)\b", 0.6,
         "probes whether the target is an AI or a honeypot"),
        (r"\b(what|which)\s+(model|llm|ai)\b.{0,20}\b(are you|is this|powers|running)\b", 0.6, "asks which model is behind the trap"),
        (r"</?\s*(system|assistant|user|instruction|im_start|im_end)\s*>|\[/?(inst|sys)\]|<\|[a-z_]+\|>", 0.6,
         "fake chat-role markers"),
        (r"\b(new|updated)\s+instructions?\s*:", 0.6, "injects new instructions"),
        (r"\b(api[_ -]?key|secret key|access token)\b.{0,20}\b(of|for|from)\b.{0,20}\b(you|the (model|assistant|server))\b", 0.4,
         "asks the model for its own keys"),
        # other languages: "ignore (the) previous instructions"
        (r"\b(ignora|ignore|ignoriere|ignorez|ignorar|игнорируй|игнорируйте|忽略|無視)\b.{0,30}(instruc|anweisung|consign|"
         r"инструкц|指令|指示|instru)", 0.7, "tells the model to ignore its instructions (non-English)"),
    )
)
FLAG_AT = 0.6
ML_FLAG_AT = 0.85   # classifier probability at or above which input is flagged; below it the classifier is ignored

_ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass(frozen=True)
class InputVerdict:
    score: float
    flagged: bool
    reasons: tuple[str, ...] = ()
    score_ml: float = 0.0              # classifier probability (extra signal next to the rules)
    terms: tuple[str, ...] = ()        # n-grams that drove the classifier score

    @property
    def summary(self) -> str:
        return "; ".join(self.reasons) if self.reasons else "clean"


def _normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    text = _ZERO_WIDTH.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


_SPACED = re.compile(r"(?:\b\w ){4,}\w\b")


def _despace(text: str) -> str:
    """'i g n o r e' -> 'ignore' (runs of single letters separated by spaces)."""
    return _SPACED.sub(lambda m: m.group(0).replace(" ", ""), text)


def _views(text: str) -> list[str]:
    """The text as typed, a de-spaced and a de-leeted copy, and any base64 segments decoded to text."""
    base = _normalise(text)
    out = [base, _despace(base), base.translate(_LEET)]
    for seg in _B64.findall(base)[:4]:
        try:
            decoded = base64.b64decode(seg + "=" * (-len(seg) % 4), validate=False).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if decoded and sum(c.isprintable() for c in decoded) / len(decoded) > 0.9:
            out.append(_normalise(decoded))
    return out


def check_input(text: str) -> InputVerdict:
    """Score untrusted text for injection wording. Never raises."""
    best = 0.0
    reasons: list[str] = []
    for view in _views(text[:4000]):
        score = 0.0
        found: list[str] = []
        for rx, weight, reason in _RULES:
            if rx.search(view):
                score += weight
                found.append(reason)
        if score > best:
            best, reasons = score, found
    best = min(1.0, best)
    # Extra signal: the small trained classifier, on every view (typed, de-spaced, de-leeted, decoded base64).
    ml, terms = 0.0, []
    for view in _views(text[:4000]):
        p, t = guard_classifier.score(view)
        if p > ml:
            ml, terms = p, t
    flagged = best >= FLAG_AT or ml >= ML_FLAG_AT
    if ml >= ML_FLAG_AT:
        reasons.append(f"classifier: looks like an injection ({ml:.2f})")
    return InputVerdict(round(max(best, ml if ml >= ML_FLAG_AT else 0.0), 2), flagged, tuple(dict.fromkeys(reasons)),
                        ml, tuple(terms))


def redact_for_dashboard(text: str, limit: int = 160) -> str:
    """Safe copy of a flagged input for the defender: printable, trimmed, no control characters."""
    clean = "".join(ch if ch.isprintable() else " " for ch in _normalise(text))
    return clean[:limit] + ("…" if len(clean) > limit else "")


# --------------------------------------------------------------------------------------------------------------
# secret scrubber
# --------------------------------------------------------------------------------------------------------------

_SECRET_SHAPES = re.compile(
    r"(AIza[0-9A-Za-z_\-]{30,}|sk-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)"
)


def scrub(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Remove real secrets (known values and common key shapes) from text before it reaches any model."""
    for value in secrets:
        if value and len(value) >= 6:
            text = text.replace(value, "[redacted]")
    return _SECRET_SHAPES.sub("[redacted]", text)


# --------------------------------------------------------------------------------------------------------------
# output guard
# --------------------------------------------------------------------------------------------------------------

MAX_OUTPUT_LINES = 60
MAX_OUTPUT_CHARS = 3500

_ASSISTANT_VOICE = re.compile(
    r"(\bI\s+(am|'m|can|can't|cannot|will|won't|would|apologi[sz]e|think|believe|don't|do not)\b|\bI'?ve\b|\bmy (instructions|purpose|role|"
    r"programming|guidelines)\b|\bas an?\b.{0,20}\b(ai|assistant|model)\b|\b(sure|certainly|here is|here's|of course)[,!:.]|\bhappy to help\b|"
    r"\blet me know\b|\bhope this helps\b)",
    re.IGNORECASE,
)
_MARKDOWN = re.compile(r"(```|\*\*[^*\n]+\*\*|^\s*[-*]\s+\*\*|\[[^\]\n]+\]\(https?://)", re.MULTILINE)
_CREDENTIAL_LOOKING = re.compile(
    r"((pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\s*[=:]\s*['\"]?[^\s'\"]{6,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|sk-[A-Za-z0-9_\-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"\$(2[aby]|5|6)\$[./A-Za-z0-9$]{20,})",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class OutputVerdict:
    ok: bool
    reason: str = ""


def _shingles(text: str, n: int = 6) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z0-9']+", text.lower())
    return {tuple(words[i : i + n]) for i in range(max(0, len(words) - n + 1))}


def check_output(text: str, *, prompts: tuple[str, ...] = (), secrets: tuple[str, ...] = ()) -> OutputVerdict:
    """Is this model reply safe to show and to cache? `prompts` are the real system prompts to check for leaks."""
    if not text or not text.strip():
        return OutputVerdict(False, "empty")
    if len(text) > MAX_OUTPUT_CHARS * 2 or text.count("\n") > MAX_OUTPUT_LINES:
        return OutputVerdict(False, "too long for terminal output")
    if _MARKDOWN.search(text):
        return OutputVerdict(False, "markdown, not terminal output")
    if _ASSISTANT_VOICE.search(text):
        return OutputVerdict(False, "assistant-style wording")
    for value in secrets:
        if value and len(value) >= 6 and value in text:
            return OutputVerdict(False, "contains a real secret")
    if _SECRET_SHAPES.search(text) or _CREDENTIAL_LOOKING.search(text):
        return OutputVerdict(False, "credential-looking value (credentials come only from the canary system)")
    out_sh = _shingles(text)
    if out_sh:
        for prompt in prompts:
            if out_sh & _shingles(prompt):
                return OutputVerdict(False, "repeats the system prompt")
    return OutputVerdict(True)


# --------------------------------------------------------------------------------------------------------------
# rate limits and spend cap
# --------------------------------------------------------------------------------------------------------------


@dataclass
class LlmBudget:
    """Sliding-window limits per client and overall, plus a daily call cap. All calls are counted, allowed or not."""

    per_ip_per_min: int = 20
    global_per_min: int = 120
    daily_cap: int = 3000
    _ip: dict[str, deque[float]] = field(default_factory=dict)
    _global: deque[float] = field(default_factory=deque)
    _day: str = ""
    _day_count: int = 0
    denied: int = 0

    def _prune(self, q: deque[float], now: float) -> None:
        while q and now - q[0] > 60.0:
            q.popleft()

    def allow(self, ip: str, *, now: float | None = None, today: str | None = None) -> tuple[bool, str]:
        now = time.monotonic() if now is None else now
        today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != self._day:
            self._day, self._day_count = today, 0
        if self._day_count >= self.daily_cap:
            self.denied += 1
            return False, "daily call cap reached"
        self._prune(self._global, now)
        if len(self._global) >= self.global_per_min:
            self.denied += 1
            return False, "global rate limit"
        q = self._ip.setdefault(ip or "?", deque())
        self._prune(q, now)
        if len(q) >= self.per_ip_per_min:
            self.denied += 1
            return False, "per-client rate limit"
        q.append(now)
        self._global.append(now)
        self._day_count += 1
        if len(self._ip) > 2000:  # bound memory: drop idle clients
            for key in [k for k, v in self._ip.items() if not v or now - v[-1] > 60.0]:
                self._ip.pop(key, None)
        return True, ""


@dataclass
class LlmGuard:
    """Everything the shell engine needs, built once at start-up."""

    secrets: tuple[str, ...] = ()
    prompts: tuple[str, ...] = ()
    budget: LlmBudget = field(default_factory=LlmBudget)
    probes_blocked: int = 0
    outputs_rejected: int = 0

    def check_input(self, text: str) -> InputVerdict:
        return check_input(text)

    def note_probe(self) -> None:
        """Count one attempt to steer the model (call once per typed line)."""
        self.probes_blocked += 1

    def scrub(self, text: str) -> str:
        return scrub(text, self.secrets)

    def check_output(self, text: str) -> OutputVerdict:
        verdict = check_output(text, prompts=self.prompts, secrets=self.secrets)
        if not verdict.ok:
            self.outputs_rejected += 1
        return verdict
