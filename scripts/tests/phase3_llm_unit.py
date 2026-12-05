"""Standalone unit tests for backend/middleware/llm_adapter.py (no network, no pytest)."""
from __future__ import annotations

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "backend"))

import httpx  # noqa: E402

from middleware import llm_adapter as L  # noqa: E402

KEY = "SECRET-KEY-123"
results: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


def client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def gem_ok(text="prod-fin-srv-01"):
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [
        {"text": "thinking", "thought": True}, {"text": text, "thoughtSignature": "x"}],
        "role": "model"}, "finishReason": "STOP"}]})


async def raises(coro, exc=Exception):
    try:
        await coro
    except exc as e:
        return e
    return None


class FakeClock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


class Stub(L.LLMAdapter):
    def __init__(self, name, behaviour, timeout_s=1.0):
        self.name, self.model, self.timeout_s, self.behaviour, self.n = name, name + "-m", timeout_s, behaviour, 0

    async def generate(self, system, prompt, *, max_tokens=256, temperature=0.3):
        self.n += 1
        b = self.behaviour
        if callable(b):
            return await b()
        if isinstance(b, Exception):
            raise b
        return b

    async def is_up(self): return True


async def test_ollama():
    seen = {}

    def h(req: httpx.Request):
        if req.url.path == "/api/chat":
            seen["body"] = json.loads(req.content)
            seen["url"] = str(req.url)
            return httpx.Response(200, json={"message": {"role": "assistant", "content": "hello"}})
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.2:1b"}]})
        return httpx.Response(404)

    a = L.OllamaAdapter("http://o:11434/", client=client(h))
    out = await a.generate("sys", "usr", max_tokens=50, temperature=0.1)
    b = seen["body"]
    check("ollama parse", out == "hello")
    check("ollama url", seen["url"] == "http://o:11434/api/chat", seen["url"])
    check("ollama body", b["model"] == "llama3.2:1b" and b["stream"] is False and b["keep_alive"] == "24h"
          and b["options"] == {"temperature": 0.1, "num_predict": 50, "num_ctx": 2048}
          and b["messages"] == [{"role": "system", "content": "sys"}, {"role": "user", "content": "usr"}])
    check("ollama is_up", await a.is_up() is True)
    await a.warmup()
    check("ollama warmup num_predict 1", seen["body"]["options"]["num_predict"] == 1)

    def h2(req):
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.2:1b:latest"}]})
        return httpx.Response(404, json={"error": "model not found"})
    a2 = L.OllamaAdapter("http://o", client=client(h2))
    check("ollama latest suffix match", await a2.is_up() is True)
    e = await raises(a2.generate("s", "p"), L.AdapterError)
    check("ollama 404 clear error", e is not None and "not found" in str(e))
    a3 = L.OllamaAdapter("http://o", model="other", client=client(h2))
    check("ollama model missing -> down", await a3.is_up() is False)

    def h3(req): raise httpx.ConnectError("boom")
    a4 = L.OllamaAdapter("http://o", client=client(h3))
    check("ollama is_up never raises", await a4.is_up() is False)
    await a4.warmup()
    check("ollama warmup never raises", True)


async def test_gemini():
    seen = {}

    def h(req: httpx.Request):
        seen["req"] = req
        seen["body"] = json.loads(req.content)
        return gem_ok()

    a = L.GeminiAdapter(KEY, client=client(h))
    out = await a.generate("sys", "usr", max_tokens=33, temperature=0.2)
    r = seen["req"]
    check("gemini text excludes thought", out == "prod-fin-srv-01", out)
    check("gemini header", r.headers.get("x-goog-api-key") == KEY)
    check("gemini key not in url", KEY not in str(r.url) and "key=" not in str(r.url))
    check("gemini url", str(r.url) == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent", str(r.url))
    check("gemini body", seen["body"] == {
        "systemInstruction": {"parts": [{"text": "sys"}]},
        "contents": [{"role": "user", "parts": [{"text": "usr"}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 33}})
    check("gemini is_up", await a.is_up() is True and await L.GeminiAdapter("").is_up() is False)

    cases = {
        "no candidates": httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}}),
        "safety": httpx.Response(200, json={"candidates": [{"finishReason": "SAFETY"}]}),
        "429": httpx.Response(429, text="slow"),
        "500": httpx.Response(500, text="oops"),
        "403": httpx.Response(403, json={"error": {"message": f"API key {KEY} not valid"}}),
        "400": httpx.Response(400, json={"error": {"message": "bad request"}}),
    }
    for name, resp in cases.items():
        ad = L.GeminiAdapter(KEY, client=client(lambda req, resp=resp: resp))
        e = await raises(ad.generate("s", "p"), Exception)
        check(f"gemini {name} -> failure", isinstance(e, L.AdapterError), repr(e))
        check(f"gemini {name} no key leak", e is not None and KEY not in str(e) and KEY not in repr(e))
        if name == "403":
            check("gemini 403 carries google message", "not valid" in str(e), str(e))
    # empty parts -> empty string (router treats as failure)
    ad = L.GeminiAdapter(KEY, client=client(lambda req: httpx.Response(200, json={"candidates": [{"content": {"parts": []}, "finishReason": "MAX_TOKENS"}]})))
    check("gemini empty parts -> ''", await ad.generate("s", "p") == "")

    def hc(req): raise httpx.ConnectError(f"fail to {req.url} with {KEY}")
    ad = L.GeminiAdapter(KEY, client=client(hc))
    e = await raises(ad.generate("s", "p"))
    check("gemini connect error no key", e is not None and KEY not in str(e) and KEY not in repr(e))

    r = L.LLMRouter(None, L.GeminiAdapter(KEY, client=client(lambda req: httpx.Response(500))))
    await raises(r.generate("s", "p"))
    check("status never has key", KEY not in json.dumps(r.status()) and KEY not in repr(L.GeminiAdapter(KEY)))


async def test_router():
    clock = FakeClock()
    p, f = Stub("ollama", "primary text"), Stub("gemini", "fallback text")
    r = L.LLMRouter(p, f, clock=clock)
    res = await r.generate("s", "p")
    check("router primary success", res.text == "primary text" and res.provider == "ollama"
          and res.fallback_used is False and res.model == "ollama-m" and f.n == 0)
    st = r.status()
    check("status contents", st["primary"]["state"] == "up" and st["fallback"]["state"] == "unknown"
          and st["calls"] == {"ollama": 1, "gemini": 0} and st["fallbacks"] == 0 and st["failures"] == 0
          and st["primary"]["name"] == "ollama" and st["primary"]["last_ok_age_s"] == 0.0)

    # timeout -> fallback (stub never returns; timeout_s 0.05 -> outer 1.05s... use tiny)
    async def hang():
        await asyncio.sleep(30)
    p = Stub("ollama", hang, timeout_s=0.05)
    f = Stub("gemini", "fb")
    # patch outer margin by using small timeout; outer = 1.05s
    r = L.LLMRouter(p, f, clock=clock)
    res = await r.generate("s", "p")
    check("timeout -> fallback", res.provider == "gemini" and res.fallback_used is True)
    st = r.status()
    check("timeout status", st["primary"]["state"] == "down" and st["primary"]["last_error"] == "timeout"
          and st["fallbacks"] == 1 and st["failures"] == 1 and st["calls"]["gemini"] == 1)

    # cooldown
    p = Stub("ollama", L.AdapterError("http_500"))
    f = Stub("gemini", "fb")
    r = L.LLMRouter(p, f, failure_threshold=2, cool_down_s=30.0, clock=clock)
    await r.generate("s", "p")
    await r.generate("s", "p")
    check("two failures hit primary", p.n == 2)
    check("cooldown state", r.status()["primary"]["state"] == "cooldown")
    res = await r.generate("s", "p")
    check("cooldown skips primary", p.n == 2 and res.fallback_used and res.provider == "gemini")
    clock.t += 31
    p.behaviour = "recovered"
    res = await r.generate("s", "p")
    check("trial after cooldown, success resets", p.n == 3 and res.provider == "ollama"
          and not res.fallback_used and r.status()["primary"]["state"] == "up")

    # empty output -> fallback
    r = L.LLMRouter(Stub("ollama", "  "), Stub("gemini", "ok"), clock=clock)
    res = await r.generate("s", "p")
    check("empty primary -> fallback", res.text == "ok" and res.fallback_used)

    # both failing
    r = L.LLMRouter(Stub("ollama", L.AdapterError("timeout")), Stub("gemini", L.AdapterError("rate_limited")), clock=clock)
    e = await raises(r.generate("s", "p"), L.LLMUnavailable)
    check("both fail -> LLMUnavailable", isinstance(e, L.LLMUnavailable) and "ollama" in str(e) and "gemini" in str(e), repr(e))
    r = L.LLMRouter(None, None)
    check("no adapters -> LLMUnavailable", isinstance(await raises(r.generate("s", "p"), L.LLMUnavailable), L.LLMUnavailable))

    # semaphore busy -> skip to fallback
    old = L.OLLAMA_QUEUE_WAIT_S
    L.OLLAMA_QUEUE_WAIT_S = 0.1
    gate = asyncio.Event()

    async def slow():
        await gate.wait()
        return "slow text"
    p = Stub("ollama", slow, timeout_s=10)
    f = Stub("gemini", "fb")
    r = L.LLMRouter(p, f, clock=clock)
    t1 = asyncio.create_task(r.generate("s", "p"))
    await asyncio.sleep(0.02)
    res2 = await r.generate("s", "p2")
    check("busy ollama -> fallback", res2.provider == "gemini" and res2.fallback_used)
    check("busy skip not a failure", r.status()["failures"] == 0 and r.status()["primary"]["state"] != "down")
    gate.set()
    res1 = await t1
    check("first request completes on ollama", res1.provider == "ollama")
    L.OLLAMA_QUEUE_WAIT_S = old

    # probe caching
    class P(Stub):
        async def is_up(self):
            self.n += 1
            return True
    pp = P("ollama", "x")
    r = L.LLMRouter(pp, None, clock=clock)
    a1 = await r.probe()
    await r.probe()
    check("probe cached", pp.n == 1 and a1 == {"primary": True, "fallback": None})
    clock.t += 11
    await r.probe()
    check("probe refreshes after ttl", pp.n == 2)


async def test_build():
    kw = dict(ollama_url="http://o", ollama_model="m", gemini_api_key=KEY, gemini_model="g",
              ollama_timeout_s=5, gemini_timeout_s=6)

    def names(r):
        s = r.status()
        return (s["primary"] and s["primary"]["name"], s["fallback"] and s["fallback"]["name"])

    check("build ollama+gemini", names(L.build_router(provider="ollama", fallback="gemini", **kw)) == ("ollama", "gemini"))
    check("build gemini only", names(L.build_router(provider="gemini", fallback="none", **kw)) == ("gemini", None))
    check("build none", names(L.build_router(provider="none", fallback="none", **kw)) == (None, None))
    check("build same twice", names(L.build_router(provider="ollama", fallback="ollama", **kw)) == ("ollama", None))
    check("build missing key", names(L.build_router(provider="ollama", fallback="gemini", **{**kw, "gemini_api_key": ""})) == ("ollama", None))
    check("build missing url", names(L.build_router(provider="ollama", fallback="gemini", **{**kw, "ollama_url": ""})) == ("gemini", None))
    r = L.build_router(provider="ollama", fallback="gemini", **kw)
    await r.aclose()
    check("aclose ok", True)


async def main():
    for t in (test_ollama, test_gemini, test_router, test_build):
        try:
            await t()
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(t.__name__ + " crashed", False, repr(e))
    bad = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(bad)}/{len(results)} passed")
    sys.exit(1 if bad else 0)


asyncio.run(main())
