"""Design-review captures: drives the real attack chain, then screenshots every screen at desktop and phone width.

Run via scripts/capture_ui.sh. Output: scripts/browser/review/*.png (git-ignored). Not part of the pass/fail suites.
"""
import os
import re
import time

from playwright.sync_api import expect, sync_playwright

PUB = os.environ.get("PUB_URL", "http://127.0.0.1:8080")
DASH = os.environ.get("DASH_URL", "http://127.0.0.1:8081")
TOKEN = os.environ["DASH_TOKEN"]
OUT = os.environ.get("OUT_DIR", "/work/review")
os.makedirs(OUT, exist_ok=True)

CHAIN = [
    "whoami",
    "ls -la /opt/backups",
    "cat /opt/backups/.env.bak",
    "sudo -l",
    "sudo cat /opt/backups/.env.bak",
    "uname -a",
]

with sync_playwright() as p:
    browser = p.chromium.launch()
    dctx = browser.new_context(viewport={"width": 1440, "height": 900})
    dash = dctx.new_page()
    dash.goto(DASH)
    dash.screenshot(path=f"{OUT}/d0_dash_login.png")
    dash.fill("#access-token", TOKEN)
    dash.click("button[type=submit]")
    expect(dash.get_by_text("Live attack map")).to_be_visible(timeout=10000)
    time.sleep(1.0)
    dash.screenshot(path=f"{OUT}/d1_dash_before.png")

    pctx = browser.new_context(viewport={"width": 1440, "height": 900})
    portal = pctx.new_page()
    portal.goto(PUB)
    expect(portal.locator("#username")).to_be_visible(timeout=8000)
    portal.screenshot(path=f"{OUT}/p0_login.png")
    portal.fill("#username", "admin")
    portal.fill("#password", "wrong")
    portal.click("button[type=submit]")
    expect(portal.get_by_text("Invalid credentials")).to_be_visible(timeout=8000)
    portal.screenshot(path=f"{OUT}/p1_login_error.png")
    portal.fill("#password", "admin123")
    portal.click("button[type=submit]")
    expect(portal.get_by_text("prod-fin-srv-01").first).to_be_visible(timeout=10000)
    time.sleep(0.5)
    portal.screenshot(path=f"{OUT}/p2_console.png", full_page=True)
    portal.get_by_role("button", name="Access control").click()
    portal.screenshot(path=f"{OUT}/p3_console_restricted.png")

    portal.get_by_role("link", name=re.compile("Open Web SSH Terminal")).first.click()
    expect(portal.get_by_text("CONNECTED", exact=True)).to_be_visible(timeout=10000)
    portal.locator(".xterm").click()
    for cmd in CHAIN:
        portal.keyboard.type(cmd, delay=15)
        portal.keyboard.press("Enter")
        time.sleep(2.5)
        if cmd.startswith("sudo") and "-l" not in cmd:
            time.sleep(1.5)
    portal.screenshot(path=f"{OUT}/p4_terminal.png")

    time.sleep(1.0)
    dash.screenshot(path=f"{OUT}/d2_dash_after.png")
    # select the session that went deepest and look at the focus view
    dash.locator("aside li button").first.click()
    time.sleep(0.6)
    dash.screenshot(path=f"{OUT}/d3_dash_selected.png")

    # phone widths
    for name, url, sel in (("m_login", PUB, "#username"), ("m_dash", DASH, "#access-token")):
        ctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
        pg = ctx.new_page()
        pg.goto(url)
        expect(pg.locator(sel)).to_be_visible(timeout=8000)
        pg.screenshot(path=f"{OUT}/{name}.png")
        ctx.close()
    mctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
    mdash = mctx.new_page()
    mdash.goto(DASH)
    mdash.fill("#access-token", TOKEN)
    mdash.click("button[type=submit]")
    expect(mdash.get_by_text("Live attack map")).to_be_visible(timeout=10000)
    time.sleep(1.0)
    mdash.screenshot(path=f"{OUT}/m_dash_in.png")
    over = mdash.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    print("mobile dashboard horizontal overflow px:", over)
    pctx2 = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
    mp = pctx2.new_page()
    mp.goto(PUB)
    mp.fill("#username", "admin")
    mp.fill("#password", "admin123")
    mp.click("button[type=submit]")
    expect(mp.get_by_text("prod-fin-srv-01").first).to_be_visible(timeout=10000)
    time.sleep(0.5)
    mp.screenshot(path=f"{OUT}/m_console.png", full_page=True)
    print("mobile console horizontal overflow px:", mp.evaluate("document.documentElement.scrollWidth - window.innerWidth"))
    browser.close()
print("captured")
