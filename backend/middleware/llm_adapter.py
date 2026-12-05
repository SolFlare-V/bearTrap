"""Swappable LLM adapter: Ollama (primary) + Gemini (fallback) behind a failure-aware router.

Never logs prompts/outputs; never exposes API keys in logs, errors or status().
"""
from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable

import httpx

log = logging.getLogger("beartrap.llm")

OLLAMA_QUEUE_WAIT_S = 3.0
OLLAMA_CONCURRENCY = 1
GEMINI_CONCURRENCY = 4
PROBE_TTL_S = 10.0
GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


@dataclass(frozen=True)
class LLMResult:
    text: str
    provider: str  # "ollama" | "gemini"
    model: str
    latency_ms: int
    fallback_used: bool


class LLMUnavailable(Exception):
    """Every configured provider failed or was skipped."""


class AdapterError(Exception):
    """Adapter failure. `kind` is a short, safe label; message is truncated and secret-free."""

    def __init__(self, kind: str, message: str = "") -> None:
        self.kind = kind
        super().__init__(f"{kind}: {message}"[:200] if message else kind)


def _trunc(s: str, n: int = 200) -> str:
    return s if len(s) <= n else s[:n]


class LLMAdapter(ABC):
    name: str
    model: str
    timeout_s: float

    @abstractmethod
    async def generate(self, system: str, prompt: str, *, max_tokens: int = 256,
                       temperature: float = 0.3) -> str: ...

    @abstractmethod
    async def is_up(self) -> bool: ...

    async def aclose(self) -> None:
        client = getattr(self, "_client", None)
        if client is not None and getattr(self, "_owns_client", False):
            await client.aclose()


class _HttpAdapter(LLMAdapter):
    def __init__(self, timeout_s: float, client: httpx.AsyncClient | None) -> None:
        self.timeout_s = timeout_s
        self._client = client
        self._owns_client = client is None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout_s)
        return self._client

    def _redact(self, s: str) -> str:
        return s


class OllamaAdapter(_HttpAdapter):
    name = "ollama"

    def __init__(self, base_url: str, model: str = "llama3.2:1b", timeout_s: float = 12.0,
                 *, client: httpx.AsyncClient | None = None) -> None:
        super().__init__(timeout_s, client)
        self.base_url = base_url.rstrip("/")
        self.model = model

    async def _chat(self, system: str, prompt: str, max_tokens: int, temperature: float, *, timeout_s: float | None = None) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": prompt}],
            "stream": False,
            "keep_alive": "24h",
            "options": {"temperature": temperature, "num_predict": max_tokens, "num_ctx": 2048},
        }
        try:
            resp = await self._http().post(f"{self.base_url}/api/chat", json=body,
                                           timeout=timeout_s or self.timeout_s)
        except httpx.TimeoutException as exc:
            raise AdapterError("timeout") from exc
        except httpx.HTTPError as exc:
            raise AdapterError("connect", type(exc).__name__) from exc
        if resp.status_code == 404:
            raise AdapterError("model_not_found",
                               f"ollama model '{self.model}' not found (ollama pull it)")
        if resp.status_code >= 400:
            raise AdapterError(f"http_{resp.status_code}", _trunc(resp.text, 120))
        try:
            return str(resp.json()["message"]["content"])
        except (ValueError, KeyError, TypeError) as exc:
            raise AdapterError("bad_response") from exc

    async def generate(self, system: str, prompt: str, *, max_tokens: int = 256,
                       temperature: float = 0.3) -> str:
        return await self._chat(system, prompt, max_tokens, temperature)

    async def is_up(self) -> bool:
        try:
            resp = await self._http().get(f"{self.base_url}/api/tags", timeout=2.0)
            if resp.status_code != 200:
                return False
            names = {m.get("name", "") for m in resp.json().get("models", [])}
            want = self.model
            alt = want[:-7] if want.endswith(":latest") else f"{want}:latest"
            return want in names or alt in names
        except Exception:  # noqa: BLE001 - probe must never raise
            return False

    async def warmup(self) -> None:
        try:
            await asyncio.wait_for(self._chat("", "hi", 1, 0.0, timeout_s=180.0), 185.0)  # the first load of the model is slow on a CPU
            log.info("ollama warmup ok model=%s", self.model)
        except Exception as exc:  # noqa: BLE001
            log.warning("ollama warmup failed model=%s kind=%s", self.model,
                        getattr(exc, "kind", type(exc).__name__))


class GeminiAdapter(_HttpAdapter):
    name = "gemini"

    def __init__(self, api_key: str, model: str = "gemini-3.1-flash-lite", timeout_s: float = 15.0,
                 *, client: httpx.AsyncClient | None = None) -> None:
        super().__init__(timeout_s, client)
        self._api_key = api_key
        self.model = model

    def __repr__(self) -> str:
        return f"GeminiAdapter(model={self.model!r})"

    def _redact(self, s: str) -> str:
        return s.replace(self._api_key, "***") if self._api_key else s

    async def generate(self, system: str, prompt: str, *, max_tokens: int = 256,
                       temperature: float = 0.3) -> str:
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
        }
        try:
            resp = await self._http().post(
                f"{GEMINI_BASE}/{self.model}:generateContent", json=body,
                headers={"x-goog-api-key": self._api_key}, timeout=self.timeout_s)
        except httpx.TimeoutException as exc:
            raise AdapterError("timeout") from None
        except httpx.HTTPError as exc:
            raise AdapterError("connect", type(exc).__name__) from None
        code = resp.status_code
        if code == 429:
            raise AdapterError("rate_limited")
        if code >= 500:
            raise AdapterError(f"http_{code}")
        if code >= 400:
            msg = ""
            try:
                msg = str(resp.json().get("error", {}).get("message", ""))
            except (ValueError, AttributeError):
                pass
            raise AdapterError(f"http_{code}", self._redact(_trunc(msg, 150)))
        try:
            data = resp.json()
        except ValueError:
            raise AdapterError("bad_response") from None
        cands = data.get("candidates") if isinstance(data, dict) else None
        if not cands:
            raise AdapterError("blocked", "no candidates")
        cand = cands[0]
        reason = str(cand.get("finishReason", ""))
        if reason in ("SAFETY", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "RECITATION"):
            raise AdapterError("blocked", reason)
        parts = (cand.get("content") or {}).get("parts") or []
        return "".join(p.get("text", "") for p in parts
                       if isinstance(p, dict) and not p.get("thought"))

    async def is_up(self) -> bool:
        return bool(self._api_key)


class _Slot:
    """Router-side bookkeeping for one adapter."""

    def __init__(self, adapter: LLMAdapter, is_fallback: bool) -> None:
        self.adapter = adapter
        self.is_fallback = is_fallback
        self.sem = asyncio.Semaphore(OLLAMA_CONCURRENCY if adapter.name == "ollama"
                                     else GEMINI_CONCURRENCY)
        self.consecutive = 0
        self.cooldown_until = 0.0
        self.last_error: str | None = None
        self.last_ok: float | None = None
        self.tried = False
        self.last_failed = False


class LLMRouter:
    def __init__(self, primary: LLMAdapter | None, fallback: LLMAdapter | None, *,
                 failure_threshold: int = 2, cool_down_s: float = 30.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._primary = _Slot(primary, False) if primary is not None else None
        self._fallback = _Slot(fallback, True) if fallback is not None else None
        self._slots = [s for s in (self._primary, self._fallback) if s is not None]
        self._threshold = failure_threshold
        self._cool = cool_down_s
        self._clock = clock
        self._calls = {"ollama": 0, "gemini": 0}
        self._fallbacks = 0
        self._failures = 0
        self._probe_cache: tuple[float, dict] | None = None

    def _in_cooldown(self, s: _Slot) -> bool:
        return s.consecutive >= self._threshold and self._clock() < s.cooldown_until

    def _fail(self, s: _Slot, kind: str) -> None:
        s.consecutive += 1
        s.last_error = _trunc(kind)
        s.last_failed = True
        s.tried = True
        self._failures += 1
        if s.consecutive >= self._threshold:
            s.cooldown_until = self._clock() + self._cool
        log.warning("llm failure provider=%s model=%s kind=%s", s.adapter.name,
                    s.adapter.model, _trunc(kind, 60))

    async def _attempt(self, s: _Slot, system: str, prompt: str, max_tokens: int,
                       temperature: float) -> tuple[str | None, str]:
        """Return (text, error_kind); text is None on failure or skip."""
        a = s.adapter
        wait = OLLAMA_QUEUE_WAIT_S if a.name == "ollama" else a.timeout_s + 1
        try:
            await asyncio.wait_for(s.sem.acquire(), wait)
        except asyncio.TimeoutError:
            return None, "busy"
        try:
            try:
                text = await asyncio.wait_for(
                    a.generate(system, prompt, max_tokens=max_tokens, temperature=temperature),
                    a.timeout_s + 1)
            except asyncio.TimeoutError:
                self._fail(s, "timeout")
                return None, "timeout"
            except AdapterError as exc:
                self._fail(s, str(exc))
                return None, exc.kind
            except Exception as exc:  # noqa: BLE001
                self._fail(s, type(exc).__name__)
                return None, type(exc).__name__
            if not text or not text.strip():
                self._fail(s, "empty")
                return None, "empty"
            s.consecutive = 0
            s.last_failed = False
            s.tried = True
            s.last_error = None
            s.last_ok = self._clock()
            self._calls[a.name] = self._calls.get(a.name, 0) + 1
            return text, ""
        finally:
            s.sem.release()

    async def generate(self, system: str, prompt: str, *, max_tokens: int = 256,
                       temperature: float = 0.3) -> LLMResult:
        errors: list[str] = []
        for s in self._slots:
            if self._in_cooldown(s):
                errors.append(f"{s.adapter.name}=cooldown")
                continue
            t0 = time.monotonic()
            text, kind = await self._attempt(s, system, prompt, max_tokens, temperature)
            if text is not None:
                if s.is_fallback:
                    self._fallbacks += 1
                lat = int((time.monotonic() - t0) * 1000)
                log.info("llm ok provider=%s model=%s latency_ms=%d fallback=%s",
                         s.adapter.name, s.adapter.model, lat, s.is_fallback)
                return LLMResult(text=text, provider=s.adapter.name, model=s.adapter.model,
                                 latency_ms=lat, fallback_used=s.is_fallback)
            errors.append(f"{s.adapter.name}={kind}")
        raise LLMUnavailable("; ".join(errors) if errors else "no providers configured")

    def _slot_status(self, s: _Slot | None) -> dict | None:
        if s is None:
            return None
        if self._in_cooldown(s):
            state = "cooldown"
        elif not s.tried:
            state = "unknown"
        else:
            state = "down" if s.last_failed else "up"
        return {
            "name": s.adapter.name, "model": s.adapter.model, "state": state,
            "last_error": s.last_error,
            "last_ok_age_s": None if s.last_ok is None else round(self._clock() - s.last_ok, 1),
        }

    def status(self) -> dict:
        return {"primary": self._slot_status(self._primary),
                "fallback": self._slot_status(self._fallback),
                "calls": dict(self._calls), "fallbacks": self._fallbacks,
                "failures": self._failures}

    async def probe(self) -> dict:
        now = self._clock()
        if self._probe_cache and now - self._probe_cache[0] < PROBE_TTL_S:
            return dict(self._probe_cache[1])

        async def one(s: _Slot | None) -> bool | None:
            if s is None:
                return None
            try:
                return bool(await asyncio.wait_for(s.adapter.is_up(), 3.0))
            except Exception:  # noqa: BLE001
                return False

        p, f = await asyncio.gather(one(self._primary), one(self._fallback))
        result = {"primary": p, "fallback": f}
        self._probe_cache = (now, result)
        return dict(result)

    async def aclose(self) -> None:
        for s in self._slots:
            try:
                await s.adapter.aclose()
            except Exception:  # noqa: BLE001
                pass


def _make(kind: str, *, ollama_url: str, ollama_model: str, gemini_api_key: str,
          gemini_model: str, ollama_timeout_s: float,
          gemini_timeout_s: float) -> LLMAdapter | None:
    if kind == "ollama" and ollama_url:
        return OllamaAdapter(ollama_url, ollama_model, ollama_timeout_s)
    if kind == "gemini" and gemini_api_key:
        return GeminiAdapter(gemini_api_key, gemini_model, gemini_timeout_s)
    return None


def build_router(*, provider: str, fallback: str, ollama_url: str, ollama_model: str,
                 gemini_api_key: str, gemini_model: str, ollama_timeout_s: float,
                 gemini_timeout_s: float) -> LLMRouter:
    kw = dict(ollama_url=ollama_url, ollama_model=ollama_model, gemini_api_key=gemini_api_key,
              gemini_model=gemini_model, ollama_timeout_s=ollama_timeout_s,
              gemini_timeout_s=gemini_timeout_s)
    provider, fallback = (provider or "none").lower(), (fallback or "none").lower()
    if fallback == provider:
        fallback = "none"
    primary_a = _make(provider, **kw)
    fallback_a = _make(fallback, **kw)
    if primary_a is None and fallback_a is not None:
        primary_a, fallback_a = fallback_a, None
    return LLMRouter(primary_a, fallback_a)
