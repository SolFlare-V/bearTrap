"""Headless-browser end-to-end test (Playwright + Chromium) of the portal and the defender dashboard.

Runs in a throwaway container (see scripts/verify_browser.sh). Screenshots go to scripts/browser/screenshots/.
Covers: portal login (bad / SQLi), console page, web terminal, defender token login, live feed, sign-out,
paste cap, console errors, attacker-visible strings, mobile overflow.
"""
import os
import re
import sys
import time
import traceback

from playwright.sync_api import expect, sync_playwright

PUB = os.environ.get("PUB_URL", "http://127.0.0.1:8080")
DASH = os.environ.get("DASH_URL", "http://127.0.0.1:8081")
TOKEN = os.environ["DASH_TOKEN"]
OUT = os.environ.get("OUT_DIR", "/work/screenshots")
os.makedirs(OUT, exist_ok=True)

passed = failed = 0
console_errors = []
requested_urls = []


def log_result(ok, name, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS  {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}  {detail}")


def step(page, name, fn):
    try:
        fn()
        log_result(True, name)
    except Exception as exc:  # noqa: BLE001
        msg = str(exc).strip().splitlines()[0][:220] if str(exc).strip() else type(exc).__name__
        log_result(False, name, f"({msg})")
        try:
            page.screenshot(path=f"{OUT}/FAILED_{re.sub(r'[^a-z0-9]+', '_', name.lower())[:50]}.png")
        except Exception:  # noqa: BLE001
            pass
        if os.environ.get("VERBOSE"):
            traceback.print_exc()


def watch(page, label):
    page.on("pageerror", lambda e: console_errors.append(f"{label} pageerror: {e}"))
    page.on(
        "console",
        lambda m: console_errors.append(f"{label} console.error: {m.text}")
        if m.type == "error" and "Failed to load resource" not in m.text
        else None,
    )
    page.on("request", lambda r: requested_urls.append(r.url))


def xterm_text(page):
    return page.locator(".xterm-rows").inner_text()


with sync_playwright() as p:
    browser = p.chromium.launch()

    # ------------------------------------------------------------------ defender dashboard: login
    print("== 1. Defender dashboard sign-in")
    dctx = browser.new_context(viewport={"width": 1440, "height": 900})
    dash = dctx.new_page()
    watch(dash, "dashboard")
    dash.goto(DASH)

    step(dash, "dashboard shows the token login screen when signed out",
         lambda: expect(dash.locator("#access-token")).to_be_visible(timeout=8000))
    dash.screenshot(path=f"{OUT}/01_dashboard_login.png")

    def wrong_token():
        dash.fill("#access-token", "definitely-wrong-token")
        dash.click("button[type=submit]")
        expect(dash.get_by_text("Invalid access token")).to_be_visible(timeout=8000)
        expect(dash.locator("#access-token")).to_be_visible()
    step(dash, "wrong token shows an error and stays on the login screen", wrong_token)

    def right_token():
        dash.fill("#access-token", TOKEN)
        dash.click("button[type=submit]")
        expect(dash.get_by_text("Live attack map")).to_be_visible(timeout=10000)
    step(dash, "correct token opens the dashboard", right_token)
    step(dash, "dashboard WebSocket reaches LIVE state",
         lambda: expect(dash.get_by_text("LIVE", exact=False).first).to_be_visible(timeout=10000))
    dash.screenshot(path=f"{OUT}/02_dashboard_empty.png")

    def token_not_exposed():
        storage = dash.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
        assert TOKEN not in storage, "token found in web storage"
        assert TOKEN not in dash.url, "token found in URL"
        assert all(TOKEN not in u for u in requested_urls if "/api/auth/login" not in u), "token appears in a request URL"
        assert "bt_dash" not in dash.evaluate("document.cookie"), "auth cookie is readable by JavaScript"
    step(dash, "token is not in storage/URL and the auth cookie is HttpOnly", token_not_exposed)

    # ------------------------------------------------------------------ portal
    print("== 2. Attacker portal")
    pctx = browser.new_context(viewport={"width": 1440, "height": 900})
    portal = pctx.new_page()
    watch(portal, "portal")
    portal.goto(PUB)

    step(portal, "portal title and login form render",
         lambda: (expect(portal).to_have_title(re.compile("FinCore")), expect(portal.locator("#username")).to_be_visible(timeout=8000)))
    portal.screenshot(path=f"{OUT}/03_portal_login.png")

    def bad_login():
        portal.fill("#username", "admin")
        portal.fill("#password", "not-the-password")
        portal.click("button[type=submit]")
        expect(portal.get_by_text("Invalid credentials")).to_be_visible(timeout=8000)
    step(portal, "wrong credentials show an error", bad_login)
    portal.screenshot(path=f"{OUT}/04_portal_bad_login.png")

    def good_login():
        portal.fill("#username", "' OR 1=1 --")
        portal.fill("#password", "x")
        portal.click("button[type=submit]")
        expect(portal.get_by_text("prod-fin-srv-01").first).to_be_visible(timeout=10000)
    step(portal, "SQL injection login lands on the internal console", good_login)
    step(portal, "console lists services, the DB link and bait files",
         lambda: (expect(portal.locator("body")).to_contain_text(re.compile("fincore", re.I)),
                  expect(portal.locator("body")).to_contain_text("readme_temp.txt")))
    portal.screenshot(path=f"{OUT}/05_portal_console.png")

    step(portal, "console survives a page reload (session cookie)",
         lambda: (portal.reload(), expect(portal.get_by_text("prod-fin-srv-01").first).to_be_visible(timeout=10000)))

    def open_terminal():
        portal.get_by_role("link", name=re.compile("Open Web SSH Terminal")).first.click()
        expect(portal.get_by_text("CONNECTED", exact=True)).to_be_visible(timeout=10000)
        expect(portal.locator(".xterm-rows")).to_contain_text("Ubuntu", timeout=10000)
    step(portal, "web terminal connects and shows the Ubuntu banner", open_terminal)

    def type_commands():
        portal.locator(".xterm").click()
        portal.keyboard.type("lsb_release -cs", delay=40)
        portal.keyboard.press("Enter")
        expect(portal.locator(".xterm-rows")).to_contain_text("jammy", timeout=12000)
        portal.keyboard.type("echo hello browser", delay=40)
        portal.keyboard.press("Enter")
        expect(portal.locator(".xterm-rows")).to_contain_text("hello browser", timeout=12000)
    step(portal, "typing commands in the terminal gets answers", type_commands)
    portal.screenshot(path=f"{OUT}/06_portal_terminal.png")

    # ------------------------------------------------------------------ live feed on the dashboard
    print("== 3. Live feed")
    def feed_has_events():
        body = dash.locator("body")
        expect(body).to_contain_text("lsb_release -cs", timeout=10000)
        expect(body).to_contain_text("echo hello browser", timeout=10000)
        expect(body).to_contain_text("auth/login", timeout=10000)
    step(dash, "dashboard shows the login attempts and terminal commands live", feed_has_events)
    dash.screenshot(path=f"{OUT}/07_dashboard_live_feed.png")

    def session_listed():
        expect(dash.locator("body")).to_contain_text(re.compile(r"\d+\.\d+\.\d+\.\d+"), timeout=5000)
    step(dash, "dashboard lists the attacker session with an IP", session_listed)

    def phase5_tabs():
        dash.get_by_role("button", name="Dossier & Actions").click()
        expect(dash.get_by_text("MITRE ATT&CK Mapping")).to_be_visible(timeout=6000)
        dash.get_by_role("button", name="Session Replay").click()
        expect(dash.get_by_label("Replay timeline scrubber")).to_be_visible(timeout=6000)
        dash.get_by_role("button", name=re.compile("Vaccination & Metrics")).click()
        expect(dash.get_by_text("Auto-Vaccination Rules")).to_be_visible(timeout=6000)
        expect(dash.get_by_role("button", name="Vaccinate & Block").or_(dash.get_by_role("button", name="Undo")).first).to_be_visible(timeout=6000)
        expect(dash.get_by_text("Defence activity").first).to_be_visible(timeout=6000)
        dash.get_by_role("button", name="Live Feed").click()
        expect(dash.get_by_text("Live Event Telemetry")).to_be_visible(timeout=6000)
    step(dash, "dashboard Dossier, Replay, and Vaccination tabs render and switch cleanly", phase5_tabs)

    def new_views():
        # Investigation graph and the paper case file (UI redesign), plus deep links.
        dash.get_by_role("button", name="Investigation", exact=True).click()
        expect(dash.get_by_text("Route through the trap").first).to_be_visible(timeout=8000)
        dash.get_by_role("button", name="Case File", exact=True).click()
        expect(dash.locator("#case-file-root")).to_be_visible(timeout=8000)
        expect(dash.get_by_role("button", name=re.compile("Print")).first).to_be_visible(timeout=6000)
        assert "view=case" in dash.evaluate("location.hash"), "tab did not update the address hash"
        dash.get_by_role("button", name="Live Feed").click()
        expect(dash.get_by_text("Live Event Telemetry")).to_be_visible(timeout=6000)
    step(dash, "dashboard Investigation graph and Case File views render", new_views)

    def theme_switch():
        dash.get_by_role("radio", name=re.compile("Dark")).click()
        assert dash.evaluate("document.documentElement.dataset.theme") == "dark"
        dash.get_by_role("radio", name=re.compile("Light")).click()
        assert dash.evaluate("document.documentElement.dataset.theme") == "light"
        dash.screenshot(path=f"{OUT}/07b_dashboard_light.png")
        dash.get_by_role("radio", name=re.compile("Dark")).click()
        stored = dash.evaluate("JSON.stringify(Object.assign({}, localStorage))")
        assert TOKEN not in stored, "the access token ended up in localStorage"
    step(dash, "dashboard theme switch (Light/Dark) works and stores no token", theme_switch)

    # ------------------------------------------------------------------ new defender features
    print("== 3b. Guided demo personas and the new defender views")

    def open_demo_panel():
        dash.get_by_role("button", name="Overview", exact=True).click()
        if dash.get_by_text("Clear demo data").count() == 0:
            dash.get_by_role("button", name=re.compile("Guided demo")).click()
        expect(dash.get_by_text("Clear demo data")).to_be_visible(timeout=8000)

    def run_persona(label, wait_s=90):
        open_demo_panel()
        dash.get_by_label(label).check(force=True)
        dash.get_by_role("button", name=re.compile("Start demo|Run again")).click()
        expect(dash.get_by_role("button", name="Run again")).to_be_visible(timeout=wait_s * 1000)

    def clear_demo():
        open_demo_panel()
        with dash.expect_navigation(timeout=20000):
            dash.get_by_role("button", name="Clear demo data").click()
        dash.wait_for_load_state("load")
        expect(dash.get_by_role("button", name="Overview", exact=True)).to_be_visible(timeout=15000)
    step(dash, "Clear demo data resets the screen", clear_demo)

    def persona_picker_lists_four():
        open_demo_panel()
        for name in ("Automated bot", "Human operator", "Web scanner", "AI agent"):
            expect(dash.get_by_label(name)).to_have_count(1, timeout=5000)
        dash.screenshot(path=f"{OUT}/08_persona_picker.png")
    step(dash, "persona picker offers bot, human, scanner and AI agent", persona_picker_lists_four)

    step(dash, "the AI agent persona runs to the end", lambda: run_persona("AI agent"))

    def agent_flagged():
        dash.get_by_role("button", name="Live Feed").click()
        expect(dash.locator("body")).to_contain_text("AI agent suspected", timeout=10000)
        expect(dash.locator("body")).to_contain_text("Model probe blocked", timeout=10000)
    step(dash, "Live Feed shows 'AI agent suspected' and 'Model probe blocked'", agent_flagged)

    def simulated_label():
        expect(dash.get_by_text("Simulated").first).to_be_visible(timeout=8000)
    step(dash, "demo sessions carry a Simulated label", simulated_label)

    def dossier_new_cards():
        dash.get_by_role("button", name="Dossier & Actions").click()
        expect(dash.get_by_text("Origin and trace")).to_be_visible(timeout=8000)
        expect(dash.get_by_text("AI agent suspected", exact=False).first).to_be_visible(timeout=8000)
        expect(dash.get_by_label("Honeytoken lookup")).to_be_visible(timeout=8000)
        dash.screenshot(path=f"{OUT}/09_dossier_new.png")
    step(dash, "Dossier shows Origin and trace, the AI agent banner and the honeytoken lookup", dossier_new_cards)

    def honeytoken_lookup_works():
        box = dash.get_by_label("Honeytoken lookup").locator("input")
        box.fill("FC-00000000")
        dash.get_by_label("Honeytoken lookup").get_by_role("button").first.click()
        expect(dash.get_by_label("Honeytoken lookup")).to_contain_text(re.compile("not|no ", re.I), timeout=8000)
    step(dash, "an unknown honeytoken value is reported as not found", honeytoken_lookup_works)

    def verdict_line():
        expect(dash.locator("body")).to_contain_text("heuristic", timeout=8000)
    step(dash, "an intent verdict (marked as a heuristic) is shown", verdict_line)

    def demo_tab():
        dash.get_by_role("button", name="Demo", exact=True).click()
        expect(dash.get_by_text("What we see")).to_be_visible(timeout=8000)
        dash.screenshot(path=f"{OUT}/10_demo_split.png")
    step(dash, "Demo tab shows the split-screen view", demo_tab)

    def investigation_trace():
        dash.get_by_role("button", name="Investigation", exact=True).click()
        expect(dash.get_by_text("Route through the trap").first).to_be_visible(timeout=8000)
        dash.screenshot(path=f"{OUT}/11_investigation.png")
    step(dash, "Investigation graph renders for the AI-agent session", investigation_trace)

    def reality_gauge():
        dash.get_by_role("button", name="Overview", exact=True).click()
        expect(dash.get_by_label("Reality score", exact=True).get_by_role("meter").first).to_be_visible(timeout=15000)
        expect(dash.get_by_label("Reality score", exact=True)).to_contain_text("our own", timeout=8000)
        dash.screenshot(path=f"{OUT}/12_reality.png")
    step(dash, "Overview shows the reality-score gauge with its honest note", reality_gauge)

    def undo_live_rules():
        # earlier sessions may have left an automatic SQLI rule live; undo it through the UI so the bot's attack is new
        dash.get_by_role("button", name=re.compile("Vaccination & Metrics")).click()
        sec = dash.get_by_label("Defence activity")
        expect(sec).to_be_visible(timeout=8000)
        for _ in range(10):
            btns = sec.get_by_role("button", name="Undo")
            if btns.count() == 0:
                break
            btns.first.click()
            dash.wait_for_timeout(2500)
    step(dash, "live automatic rules can be undone from Defence activity", undo_live_rules)

    step(dash, "the bot persona runs to the end", lambda: run_persona("Automated bot"))

    def defence_panel():
        dash.get_by_role("button", name=re.compile("Vaccination & Metrics")).click()
        expect(dash.get_by_label("Defence activity")).to_be_visible(timeout=8000)
        expect(dash.get_by_text("Attacker effort wasted")).to_be_visible(timeout=8000)
        expect(dash.get_by_text("Model probes blocked")).to_be_visible(timeout=8000)
        expect(dash.get_by_label("Defence layers")).to_be_visible(timeout=8000)
        dash.screenshot(path=f"{OUT}/13_defence_activity.png")
    step(dash, "Vaccines tab shows Defence activity, effort tile, probe counter and layers", defence_panel)

    def auto_rule_and_check():
        expect(dash.get_by_text("Automatic").first).to_be_visible(timeout=15000)
        expect(dash.get_by_label("Same attack, before and after")).to_be_visible(timeout=30000)
        expect(dash.get_by_label("Same attack, before and after")).to_contain_text("403", timeout=8000)
        dash.screenshot(path=f"{OUT}/14_before_after.png")
    step(dash, "a rule is auto-applied and the before/after 403 card appears", auto_rule_and_check)

    def exports_download():
        for label, ext in (("STIX", "json"), ("Sigma", "yml"), ("Nginx rules", "conf")):
            with dash.expect_download(timeout=10000) as dl:
                dash.get_by_role("button", name=re.compile(label)).first.click()
            assert dl.value.suggested_filename.endswith(ext), dl.value.suggested_filename
    step(dash, "the STIX, Sigma and Nginx exports download", exports_download)

    def pause_switch():
        sw = dash.get_by_role("switch")
        expect(sw).to_have_attribute("aria-checked", "true", timeout=8000)
        sw.click()
        expect(sw).to_have_attribute("aria-checked", "false", timeout=8000)
        sw.click()
        expect(sw).to_have_attribute("aria-checked", "true", timeout=8000)
    step(dash, "the pause-auto-apply switch toggles off and on", pause_switch)

    # ------------------------------------------------------------------ honeynet, routing, layout
    print("== 3c. Honeynet pivot, real-server routing panel, layout")

    def pivot_run():
        run_persona("Lateral mover", wait_s=120)
    step(dash, "the lateral-mover persona pivots across the honeynet", pivot_run)

    def honeynet_view():
        dash.get_by_role("button", name="Investigation", exact=True).click()
        expect(dash.get_by_text("Simulated honeynet", exact=False).first).to_be_visible(timeout=10000)
        expect(dash.get_by_text("emulated", exact=False).first).to_be_visible(timeout=8000)
        dash.screenshot(path=f"{OUT}/15_honeynet.png")
    step(dash, "Investigation shows the emulated honeynet hops", honeynet_view)

    def routing_panel():
        dash.get_by_role("button", name=re.compile("Vaccination & Metrics")).click()
        expect(dash.get_by_text("Real server routing", exact=False).first).to_be_visible(timeout=10000)
        expect(dash.get_by_text("Honeynet", exact=True).first).to_be_visible(timeout=8000)
    step(dash, "Vaccines tab shows the real-server routing panel and target badges", routing_panel)

    def demo_no_overlap():
        dash.get_by_role("button", name="Demo", exact=True).click()
        expect(dash.get_by_text("What we see")).to_be_visible(timeout=8000)
        ok = dash.evaluate("""() => {
          const grid = document.querySelector('section[aria-label="Defender view"]').parentElement;
          const card = document.querySelector('section[aria-label="Same attack, before and after"]');
          if (!grid || !card) return 'missing';
          return card.getBoundingClientRect().top >= grid.getBoundingClientRect().bottom - 1 ? 'ok' : 'overlap';
        }""")
        assert ok == "ok", ok
    step(dash, "Demo tab: the before/after card does not overlap the split view", demo_no_overlap)

    def no_page_scroll():
        dash.mouse.move(700, 500)
        for _ in range(12):
            dash.mouse.wheel(0, 4000)
        dash.evaluate("() => { document.body.scrollIntoView(false); window.scrollTo(0, 99999); }")
        top = dash.evaluate("() => [window.scrollY, document.scrollingElement.scrollTop, document.getElementById('root').scrollTop]")
        assert top == [0, 0, 0], top
        expect(dash.get_by_role("button", name="Overview", exact=True)).to_be_visible(timeout=5000)
    step(dash, "scrolling hard never leaves a blank page", no_page_scroll)

    # ------------------------------------------------------------------ paste cap
    print("== 4. Input limits")
    def paste_cap():
        portal.locator(".xterm").click()
        t0 = time.monotonic()
        portal.evaluate(
            """() => {
              const ta = document.querySelector('.xterm-helper-textarea');
              const dt = new DataTransfer();
              dt.setData('text/plain', 'A'.repeat(300000));
              ta.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt, bubbles: true, cancelable: true}));
            }"""
        )
        portal.keyboard.press("Enter")
        portal.keyboard.type("echo still-alive", delay=20)
        portal.keyboard.press("Enter")
        expect(portal.locator(".xterm-rows")).to_contain_text("still-alive", timeout=15000)
        assert time.monotonic() - t0 < 15, "tab froze on a 300 KB paste"
        newest = dash.evaluate(
            "async () => (await (await fetch('/api/events?limit=10')).json()).events"
            ".filter(e => e.type === 'SHELL_CMD').map(e => e.input.length)"
        )
        assert newest and max(newest) <= 1100, f"a stored command is longer than the cap: {max(newest) if newest else None}"
    step(portal, "a 300 KB paste does not freeze the tab and is capped before it is sent", paste_cap)

    # ------------------------------------------------------------------ sign-out
    print("== 5. Sign-out and access control")
    def sign_out():
        dash.get_by_role("button", name=re.compile("Sign out")).click()
        expect(dash.locator("#access-token")).to_be_visible(timeout=8000)
    step(dash, "Sign out returns to the login screen", sign_out)

    def api_locked():
        status = dash.evaluate("async () => (await fetch('/api/sessions')).status")
        assert status == 401, f"/api/sessions returned {status} after sign-out"
    step(dash, "after sign-out the defender API is locked again (401)", api_locked)

    def portal_cannot_reach_defender():
        status = portal.evaluate("async () => (await fetch('/api/sessions')).status")
        assert status == 404, f"portal origin exposes /api/sessions ({status})"
        status = portal.evaluate("async () => (await fetch('/api/health')).status")
        assert status == 404, f"portal origin exposes /api/health ({status})"
    step(portal, "the attacker origin cannot reach the defender API (404)", portal_cannot_reach_defender)

    # ------------------------------------------------------------------ hygiene
    print("== 6. Hygiene")
    def no_tells():
        html = portal.content()
        assert not re.search(r"beartrap|honeypot|decoy|canary|vaccin", html, re.I), "defender word in portal HTML"
        assert not any(re.search(r"decoy|canary|beartrap", u, re.I) for u in requested_urls if ":8080" in u), \
            "a portal request URL contains a defender word"
    step(portal, "no honeypot words in the portal page or its request URLs", no_tells)

    def _assert_no_errors():
        assert not console_errors, "; ".join(console_errors[:3])

    step(portal, "no JavaScript errors in the browser console", _assert_no_errors)

    # mobile layout
    mctx = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    mob = mctx.new_page()
    mob.goto(PUB)
    expect(mob.locator("#username")).to_be_visible(timeout=8000)
    def no_overflow():
        overflow = mob.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 1, f"horizontal overflow of {overflow}px at 375 px width"
    step(mob, "portal login fits a 375 px phone screen", no_overflow)
    mob.screenshot(path=f"{OUT}/08_portal_login_mobile.png")

    browser.close()

print(f"\nBROWSER RESULT: {passed} passed, {failed} failed")
if console_errors:
    print("console errors seen:", *console_errors[:5], sep="\n  ")
sys.exit(1 if failed else 0)
