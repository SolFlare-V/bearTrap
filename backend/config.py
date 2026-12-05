"""Runtime configuration, read once from environment variables (set in docker-compose.yml / .env)."""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass

log = logging.getLogger("beartrap.config")

_VALID_LLM_PROVIDERS = ("ollama", "gemini")
_VALID_LLM_FALLBACKS = ("ollama", "gemini", "none")


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Required environment variable {name} is not set")
    return value


def _float_env(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a number, got {raw!r}") from exc


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    database_url: str
    ghost_dir: str
    exchange_dir: str
    llm_provider: str
    ollama_url: str
    gemini_api_key: str
    dash_token: str
    cookie_secret: str
    llm_fallback: str = "none"
    ollama_model: str = "llama3.2:1b"
    gemini_model: str = "gemini-3.1-flash-lite"
    ollama_timeout_s: float = 6.0
    gemini_timeout_s: float = 7.0
    llm_calls_per_session: int = 40
    llm_per_ip_per_min: int = 20   # model calls one client may cause per minute
    llm_global_per_min: int = 120  # model calls all clients together may cause per minute
    llm_daily_cap: int = 3000      # model calls per UTC day (a proxy for spend on the optional Gemini fallback)
    auto_apply: bool = True        # AUTO_APPLY: attack rules apply to the gateway without a click (guardrails in autovax.py)
    gateway_probe_url: str = "http://nginx:8080"  # where the engine checks that an applied rule really blocks (empty = off)
    auto_apply_per_hour: int = 12  # most rules the engine may apply by itself per hour
    fs_seed_path: str = "/app/data/fs_seed.json"
    demo_mode: bool = False
    ghost_max_age_s: int = 30
    dash_cookie_ttl_s: int = 12 * 3600
    cookie_secure: bool = False  # COOKIE_SECURE=true marks every cookie Secure (use when served over HTTPS)
    dash_allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")
    session_max_time_s: int = 1800
    session_idle_s: int = 900
    # Fincore gateway routing (see middleware/fincore_router.py). Auto-approval covers only zero-false-positive signals.
    fincore_exchange_dir: str = "/fincore_exchange"
    fincore_auto_route_high_confidence: bool = False
    fincore_hostile_ttl_s: int = 6 * 3600

    @property
    def llm_configured(self) -> bool:
        """True when at least one LLM backend has what it needs (a URL for Ollama, a key for Gemini)."""
        ok = {"ollama": bool(self.ollama_url), "gemini": bool(self.gemini_api_key)}
        return ok.get(self.llm_provider, False) or ok.get(self.llm_fallback, False)


def load_settings() -> Settings:
    provider = os.environ.get("LLM_PROVIDER", "ollama").strip().lower()
    if provider not in _VALID_LLM_PROVIDERS:
        raise RuntimeError(
            f"LLM_PROVIDER must be one of {_VALID_LLM_PROVIDERS}, got {provider!r}"
        )
    fallback = os.environ.get("LLM_FALLBACK", "none").strip().lower()
    if fallback not in _VALID_LLM_FALLBACKS:
        raise RuntimeError(f"LLM_FALLBACK must be one of {_VALID_LLM_FALLBACKS}, got {fallback!r}")
    dash_token = os.environ.get("DASH_TOKEN", "").strip()
    # Fail closed: the defender API must never run with a missing or placeholder token.
    if len(dash_token) < 8 or dash_token.upper() == "CHANGE_ME":
        raise RuntimeError("DASH_TOKEN must be set to a secret of at least 8 characters (see .env.example)")
    cookie_secret = os.environ.get("COOKIE_SECRET", "").strip()
    if not cookie_secret or cookie_secret.upper() == "CHANGE_ME":
        cookie_secret = secrets.token_hex(32)
        log.warning("COOKIE_SECRET is not set: using a random secret, all cookies are invalidated on every restart")
    extra_hosts = tuple(h.strip().lower() for h in os.environ.get("DASH_ALLOWED_HOSTS", "").split(",") if h.strip())
    return Settings(
        database_url=_required("DATABASE_URL"),
        ghost_dir=os.environ.get("GHOST_DIR", "/ghost"),
        exchange_dir=os.environ.get("EXCHANGE_DIR", "/exchange"),
        llm_provider=provider,
        ollama_url=os.environ.get("OLLAMA_URL", "").strip(),
        gemini_api_key=os.environ.get("GEMINI_API_KEY", "").strip(),
        llm_fallback=fallback,
        ollama_model=os.environ.get("OLLAMA_MODEL", "llama3.2:1b").strip() or "llama3.2:1b",
        gemini_model=os.environ.get("GEMINI_MODEL", "gemini-3.1-flash-lite").strip() or "gemini-3.1-flash-lite",
        ollama_timeout_s=_float_env("OLLAMA_TIMEOUT_S", 15.0),
        gemini_timeout_s=_float_env("GEMINI_TIMEOUT_S", 7.0),
        llm_calls_per_session=int(_float_env("LLM_CALLS_PER_SESSION", 40)),
        llm_per_ip_per_min=int(_float_env("LLM_PER_IP_PER_MIN", 20)),
        llm_global_per_min=int(_float_env("LLM_GLOBAL_PER_MIN", 120)),
        llm_daily_cap=int(_float_env("LLM_DAILY_CAP", 3000)),
        auto_apply=_bool_env("AUTO_APPLY", True),
        auto_apply_per_hour=int(_float_env("AUTO_APPLY_PER_HOUR", 12)),
        gateway_probe_url=os.environ.get("GATEWAY_PROBE_URL", "http://nginx:8080"),
        fs_seed_path=os.environ.get("FS_SEED_PATH", "/app/data/fs_seed.json").strip(),
        dash_token=dash_token,
        cookie_secret=cookie_secret,
        cookie_secure=os.environ.get("COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes"),
        demo_mode=_bool_env("DEMO_MODE", False),
        dash_allowed_hosts=("localhost", "127.0.0.1", "::1") + extra_hosts,
        session_max_time_s=int(_float_env("SESSION_MAX_TIME_S", 1800)),
        session_idle_s=int(_float_env("SESSION_IDLE_S", 900)),
        fincore_exchange_dir=os.environ.get("FINCORE_EXCHANGE_DIR", "/fincore_exchange").strip() or "/fincore_exchange",
        fincore_auto_route_high_confidence=_bool_env("FINCORE_AUTO_ROUTE_HIGH_CONFIDENCE", False),
        fincore_hostile_ttl_s=int(_float_env("FINCORE_HOSTILE_TTL_S", 6 * 3600)),
    )
