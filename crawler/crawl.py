import asyncio, random, re, time, json, orjson, pathlib
from datetime import datetime, timezone
from playwright.async_api import async_playwright
import os

DATA_DIR = pathlib.Path(__file__).resolve().parents[1] / "data" / "runs"
DATA_DIR.mkdir(parents=True, exist_ok=True)

PAGE_NAV_TIMEOUT_MS = 20000       # 20s for page.goto
PLAYWRIGHT_TIMEOUT_MS = 6000      # default wait/locator timeout
CONSENT_MAX_MS = 6000             # banner hunt budget
VISIT_WATCHDOG_S = 30             # hard cap per per-domain run
MAX_CONCURRENCY = int(os.getenv("MAX_CONCURRENCY", "4"))

# ---------------- Label patterns ----------------
REJECT_LABELS = [
    # English
    re.compile(r"reject all", re.I),
    re.compile(r"reject.*cookies", re.I),
    re.compile(r"\bdecline\b", re.I),
    re.compile(r"only(?:\s+)?necessary", re.I),
    re.compile(r"reject non[-\s]?essential", re.I),
    re.compile(r"do not sell", re.I),  # US CCPA-style

    # German (DE)
    re.compile(r"alles ablehnen", re.I),
    re.compile(r"alle ablehnen", re.I),
    re.compile(r"nur notwendige", re.I),
    re.compile(r"nur erforderliche", re.I),

    # French (FR)
    re.compile(r"tout refuser", re.I),
    re.compile(r"refuser tout", re.I),
    re.compile(r"refuser les cookies", re.I),
    re.compile(r"cookies non essentiels.*refuser", re.I),

    # Spanish (ES)
    re.compile(r"rechazar todo", re.I),
    re.compile(r"rechazar las cookies", re.I),
    re.compile(r"solo necesarias", re.I),
    re.compile(r"s[oó]lo necesarias", re.I),
    re.compile(r"solo las necesarias", re.I),

    # Portuguese (PT)
    re.compile(r"rejeitar tudo", re.I),
    re.compile(r"rejeitar todos", re.I),
    re.compile(r"apenas necess[aá]rios", re.I),
    re.compile(r"somente necess[aá]rios", re.I),

    # Chinese (ZH, simplified)
    re.compile(r"全部拒绝"),          # reject all
    re.compile(r"拒绝所有"),          # reject all
    re.compile(r"仅使用必要"),        # only necessary
    re.compile(r"仅限必要"),          # only necessary

    # Hindi (HI)
    re.compile(r"सभी अस्वीकार करें"),    # reject all
    re.compile(r"केवल आवश्यक"),          # only necessary
]

ACCEPT_LABELS = [
    # English
    re.compile(r"accept all", re.I),
    re.compile(r"\bagree\b", re.I),
    re.compile(r"allow all", re.I),
    re.compile(r"consent.*all", re.I),
    re.compile(r"accept cookies", re.I),

    # German (DE)
    re.compile(r"alles akzeptieren", re.I),
    re.compile(r"alle akzeptieren", re.I),
    re.compile(r"zustimmen", re.I),

    # French (FR)
    re.compile(r"tout accepter", re.I),
    re.compile(r"accepter tout", re.I),
    re.compile(r"accepter les cookies", re.I),

    # Spanish (ES)
    re.compile(r"aceptar todo", re.I),
    re.compile(r"aceptar todas", re.I),
    re.compile(r"aceptar las cookies", re.I),

    # Portuguese (PT)
    re.compile(r"aceitar tudo", re.I),
    re.compile(r"aceitar todos", re.I),
    re.compile(r"aceitar cookies", re.I),

    # Chinese (ZH, simplified)
    re.compile(r"全部接受"),          # accept all
    re.compile(r"接受所有"),          # accept all
    re.compile(r"同意全部"),          # agree all
    re.compile(r"同意并继续"),        # agree and continue

    # Hindi (HI)
    re.compile(r"सभी स्वीकार करें"),      # accept all
    re.compile(r"सभी को स्वीकार करें"),   # accept all
]

PREFS_LABELS = [
    # English
    re.compile(r"manage preferences?", re.I),
    re.compile(r"cookie settings?", re.I),
    re.compile(r"customi[sz]e", re.I),
    re.compile(r"manage cookie", re.I),

    # German
    re.compile(r"einstellungen", re.I),
    re.compile(r"pr[aä]ferenzen", re.I),
    re.compile(r"cookie[-\s]?einstellungen", re.I),

    # French
    re.compile(r"g[ée]rer les pr[ée]f[ée]rences", re.I),
    re.compile(r"param(è|e)tres des cookies", re.I),
    re.compile(r"param(è|e)tres", re.I),
    re.compile(r"personnaliser", re.I),

    # Spanish
    re.compile(r"configurar", re.I),
    re.compile(r"configuraci[oó]n", re.I),
    re.compile(r"preferencias", re.I),
    re.compile(r"configuraci[oó]n de cookies", re.I),

    # Portuguese
    re.compile(r"gerir prefer[eê]ncias", re.I),
    re.compile(r"gerenciar prefer[eê]ncias", re.I),
    re.compile(r"configura[cç][oõ]es de cookies", re.I),
    re.compile(r"configura[cç][oõ]es", re.I),

    # Chinese
    re.compile(r"管理设置"),          # manage settings
    re.compile(r"管理偏好"),          # manage preferences
    re.compile(r"管理首选项"),        # manage preferences
    re.compile(r"cookie设置", re.I),
    re.compile(r"隐私设置"),          # privacy settings

    # Hindi (HI)
    re.compile(r"प्राथमिकताएँ प्रबंधित करें"),  # manage preferences
    re.compile(r"कुकी सेटिंग्स"),              # cookie settings
]

BLOCK_PATTERNS = [
    re.compile(r"\baccess blocked\b", re.I),
    re.compile(r"\bforbidden\b", re.I),
    re.compile(r"\b(bot|robot)\b", re.I),
    re.compile(r"\bcaptcha\b", re.I),
    re.compile(r"\bverify you are human\b", re.I),
]

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

# ---------------- Storage helpers ----------------
async def dump_storage(page):
    """
    Snapshot cookies + localStorage for the current BrowserContext / origin.
    """
    ctx = page.context
    cookies = await ctx.cookies()
    ls = await page.evaluate(
        """() => {
            const out = {};
            try {
                for (let i = 0; i < localStorage.length; i++) {
                    const k = localStorage.key(i);
                    out[k] = localStorage.getItem(k);
                }
            } catch (e) {}
            return out;
        }"""
    )
    return {"cookies": cookies, "localStorage": ls}

async def clear_storage(page):
    """
    Clear cookies for the entire context + localStorage for this origin.

    This models a user clearing site data (cookies + local storage) in the same
    browser profile (BrowserContext).
    """
    ctx = page.context
    await ctx.clear_cookies()
    await page.evaluate("""() => { try { localStorage.clear(); } catch(e){} }""")

# ---------------- Consent helpers ----------------
async def looks_blocked_or_captcha(page) -> bool:
    try:
        txt = await page.content()
    except Exception:
        txt = ""
    if any(p.search(txt or "") for p in BLOCK_PATTERNS):
        return True
    try:
        if await page.locator("iframe[src*='recaptcha'], iframe[src*='hcaptcha']").count() > 0:
            return True
        if await page.locator("[id*='captcha'], [class*='captcha']").count() > 0:
            return True
    except Exception:
        pass
    return False

async def scan_for_buttons(root, patterns):
    # root is a Page or Frame
    for sel in ["button", "a", "[role=button]", "input[type=button]"]:
        try:
            els = await root.locator(sel).all()
        except Exception:
            continue
        for h in els:
            try:
                txt = (await h.inner_text()).strip()
            except Exception:
                continue
            if not txt:
                continue
            for pat in patterns:
                if pat.search(txt):
                    return h
    return None

async def find_banner_button(page, patterns):
    # 1. main document
    btn = await scan_for_buttons(page, patterns)
    if btn:
        return btn
    # 2. iframes
    for frame in page.frames:
        try:
            btn = await scan_for_buttons(frame, patterns)
            if btn:
                return btn
        except Exception:
            continue
    return None

async def progressive_consent_hunt(page, max_ms=CONSENT_MAX_MS):
    """
    Try to find a consent banner action within a bounded budget.
    Preference order: reject > accept > prefs.
    Returns: (action_label, consent_visible, element_or_None)
    """
    step = 500
    loops = max_ms // step
    for _ in range(loops):
        # reject > accept > prefs
        btn = await find_banner_button(page, REJECT_LABELS)
        if btn:
            return ("reject", True, btn)
        btn = await find_banner_button(page, ACCEPT_LABELS)
        if btn:
            return ("accept", True, btn)
        btn = await find_banner_button(page, PREFS_LABELS)
        if btn:
            return ("prefs", True, btn)

        # Scroll a bit and give scripts time to render
        try:
            await page.mouse.wheel(0, 1000)
        except Exception:
            pass
        await page.wait_for_timeout(step)

    return (None, False, None)

async def safe_click(elem):
    try:
        await elem.click(timeout=PLAYWRIGHT_TIMEOUT_MS)
        return True
    except Exception:
        return False

async def banner_still_visible(page) -> bool:
    """
    Lightweight check to see if a consent banner is still present after an action.
    We only look for reject/accept style buttons again; preferences-only controls
    are ignored here.
    """
    try:
        btn = await find_banner_button(page, REJECT_LABELS + ACCEPT_LABELS)
        return btn is not None
    except Exception:
        return False

# ---------------- Visit logic ----------------
async def do_visit_and_snapshot(ctx, domain: str, label: str):
    """
    One logical "visit":
      - open a page
      - navigate to https://domain
      - detect & click consent (reject preferred)
      - detect block/captcha
      - screenshot
      - dump storage

    Returns (meta_dict, snapshot_dict).
    """
    page = await ctx.new_page()
    page.set_default_navigation_timeout(PAGE_NAV_TIMEOUT_MS)

    screenshot_dir = DATA_DIR / "screens"
    screenshot_dir.mkdir(exist_ok=True, parents=True)

    base_url = f"https://{domain}"

    # Navigation
    try:
        await page.goto(base_url, wait_until="domcontentloaded", timeout=PAGE_NAV_TIMEOUT_MS)
    except Exception:
        shot_path = screenshot_dir / f"{domain.replace('.', '_')}_{label}_nav_fail.png"
        try:
            await page.screenshot(path=str(shot_path))
        except Exception:
            shot_path = None
        meta = {
            "ok": False,
            "error": "nav-timeout",
            "label": label,
            "domain": domain,
            "consent_visible": False,
            "consent_action": "none",
            "consent_cookies": [],
            "reject_attempted": False,
            "reject_succeeded": False,
            "screenshot": str(shot_path) if shot_path else None,
            "ts": now(),
        }
        await page.close()
        return meta, {"cookies": [], "localStorage": {}}

    # Block/captcha?
    if await looks_blocked_or_captcha(page):
        shot_path = screenshot_dir / f"{domain.replace('.', '_')}_{label}_blocked.png"
        try:
            await page.screenshot(path=str(shot_path))
        except Exception:
            shot_path = None
        meta = {
            "ok": False,
            "error": "blocked/captcha",
            "label": label,
            "domain": domain,
            "consent_visible": False,
            "consent_action": "none",
            "consent_cookies": [],
            "reject_attempted": False,
            "reject_succeeded": False,
            "screenshot": str(shot_path) if shot_path else None,
            "ts": now(),
        }
        await page.close()
        return meta, {"cookies": [], "localStorage": {}}

    # Consent handling
    consent_visible = False
    consent_action = "none"
    reject_attempted = False
    reject_succeeded = False

    action, consent_visible, button = await progressive_consent_hunt(page, max_ms=CONSENT_MAX_MS)

    if action == "reject" and button:
        reject_attempted = True
        if await safe_click(button):
            consent_action = "reject"
    elif action == "accept" and button:
        if await safe_click(button):
            consent_action = "accept"
    elif action == "prefs" and button:
        if await safe_click(button):
            await page.wait_for_timeout(800)
            # Try to find reject/accept inside preferences view
            rbtn = await find_banner_button(page, REJECT_LABELS)
            if rbtn:
                reject_attempted = True
                if await safe_click(rbtn):
                    consent_action = "reject"
            if consent_action != "reject":
                abtn = await find_banner_button(page, ACCEPT_LABELS)
                if abtn and await safe_click(abtn):
                    consent_action = "accept"

    # After any reject attempt that appears to have been clicked, see if banner disappeared
    if reject_attempted and consent_action == "reject":
        try:
            await page.wait_for_timeout(800)
            still_visible = await banner_still_visible(page)
            reject_succeeded = not still_visible
        except Exception:
            reject_succeeded = False

    # If clicking a banner landed us on a block page, give up :(
    if await looks_blocked_or_captcha(page):
        shot_path = screenshot_dir / f"{domain.replace('.', '_')}_{label}_blocked_after_consent.png"
        try:
            await page.screenshot(path=str(shot_path))
        except Exception:
            shot_path = None
        meta = {
            "ok": False,
            "error": "blocked/captcha-after-consent",
            "label": label,
            "domain": domain,
            "consent_visible": bool(consent_visible),
            "consent_action": consent_action,
            "consent_cookies": [],
            "reject_attempted": reject_attempted,
            "reject_succeeded": reject_succeeded,
            "screenshot": str(shot_path) if shot_path else None,
            "ts": now(),
        }
        await page.close()
        return meta, {"cookies": [], "localStorage": {}}

    # small settling period
    await page.wait_for_timeout(500)

    # Screenshot
    shot_path = screenshot_dir / f"{domain.replace('.', '_')}_{label}.png"
    try:
        await page.screenshot(path=str(shot_path))
    except Exception:
        shot_path = None

    # Snapshot storage
    snap = await dump_storage(page)

    # Get consent-related cookies
    consent_cookies = [
        c for c in (snap.get("cookies") or [])
        if c.get("name") in (
            "euconsent-v2",
            "OptanonConsent",
            "OptanonAlertBoxClosed",
            "consent",
            "cookieConsent",
        )
    ]

    meta = {
        "ok": True,
        "error": None,
        "label": label,
        "domain": domain,
        "consent_visible": bool(consent_visible),
        "consent_action": consent_action,
        "consent_cookies": consent_cookies,
        "reject_attempted": reject_attempted,
        "reject_succeeded": reject_succeeded,
        "screenshot": str(shot_path) if shot_path else None,
        "ts": now(),
    }

    await page.close()
    return meta, snap

# ---------------- Per-domain pipeline ----------------
async def run_for_domain(browser, domain: str):
    """
    For each domain, we perform:

      1. Visit #1 (shared BrowserContext) → snapshot S1 ("first")
      2. Clear cookies + localStorage in the same context → snapshot S2 ("after_clear")
      3. Visit #2 in the same context → snapshot S3 ("post_clear")

    This lets us define respawning as IDs that:
      - appear in S1,
      - are absent from S2 (so we actually cleared them),
      - appear again in S3 with the same value.
    """
    # One shared context for this domain
    ctx = await browser.new_context(
        viewport={"width": 1280, "height": 800},
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        locale="en-GB",
        timezone_id="Europe/London",
    )
    ctx.set_default_timeout(PLAYWRIGHT_TIMEOUT_MS)
    await ctx.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")

    result = {"domain": domain}

    try:
        async def guarded_visit(lbl):
            return await asyncio.wait_for(
                do_visit_and_snapshot(ctx, domain, lbl),
                timeout=VISIT_WATCHDOG_S
            )

        # -------- Visit #1: initial load --------
        try:
            first_meta, first_snap = await guarded_visit("first")
        except asyncio.TimeoutError:
            await ctx.close()
            return {
                "domain": domain,
                "first": {
                    "ok": False,
                    "error": "visit-timeout(first)",
                },
                "after_clear": {"ok": False, "error": "skipped"},
                "post_clear": {"ok": False, "error": "skipped"},
            }

        # If first visit completely failed, still record and bail
        if not first_meta.get("ok"):
            await ctx.close()
            return {
                "domain": domain,
                "first": first_meta | {"snapshot": first_snap},
                "after_clear": {"ok": False, "error": "skipped"},
                "post_clear": {"ok": False, "error": "skipped"},
            }

        # -------- Clear step & snapshot --------
        # Open a temporary page at the same origin to clear localStorage
        page_for_clear = await ctx.new_page()
        page_for_clear.set_default_navigation_timeout(PAGE_NAV_TIMEOUT_MS)
        try:
            await page_for_clear.goto(f"https://{domain}", wait_until="domcontentloaded", timeout=PAGE_NAV_TIMEOUT_MS)
        except Exception:
            pass

        # Clear storage in THIS context (cookies + localStorage for this origin)
        await clear_storage(page_for_clear)
        # Immediately snapshot S2 which should be nearly empty
        after_clear_snap = await dump_storage(page_for_clear)
        await page_for_clear.close()

        after_clear_meta = {
            "ok": True,
            "error": None,
            "label": "after_clear",
            "domain": domain,
            "ts": now(),
        }

        # -------- Visit #2: post-clear --------
        try:
            post_meta, post_snap = await guarded_visit("post-clear")
        except asyncio.TimeoutError:
            post_meta = {
                "ok": False,
                "error": "visit-timeout(post-clear)",
                "label": "post-clear",
                "domain": domain,
                "consent_visible": False,
                "consent_action": "none",
                "consent_cookies": [],
                "reject_attempted": False,
                "reject_succeeded": False,
                "screenshot": None,
                "ts": now(),
            }
            post_snap = {"cookies": [], "localStorage": {}}

        result["first"] = first_meta | {"snapshot": first_snap}
        result["after_clear"] = after_clear_meta | {"snapshot": after_clear_snap}
        result["post_clear"] = post_meta | {"snapshot": post_snap}

        # Persist per-domain file
        f = DATA_DIR / f"{domain.replace('.', '_')}_{int(time.time())}.json"
        f.write_bytes(orjson.dumps(result, option=orjson.OPT_INDENT_2))
        return result

    finally:
        await ctx.close()

# ---------------- Main entry ----------------
async def run_one_domain(browser, domain: str, sem, results):
    async with sem:
        print(">>", domain)
        try:
            # Slow down a bit between domains for human-ish pacing
            await asyncio.sleep(random.uniform(2.0, 5.0))
            res = await run_for_domain(browser, domain)
            results.append(res)
        except Exception as e:
            results.append({"domain": domain, "error": repr(e)})
            print(f"[ERROR] {domain}: {e!r}")


async def main():
    seeds_path = pathlib.Path(__file__).resolve().parents[1] / "data" / "seeds.txt"
    seeds = [s.strip() for s in seeds_path.read_text().splitlines() if s.strip()]

    async with async_playwright() as p:
        # Headful (unfortunately seems to be necessary to avoid most bot detection) + mild stealth
        browser = await p.chromium.launch(
            headless=False,
            args=["--disable-blink-features=AutomationControlled"]
        )

        results = []
        sem = asyncio.Semaphore(MAX_CONCURRENCY)

        # Launch all domains as tasks for concurrency
        tasks = [
            asyncio.create_task(run_one_domain(browser, d, sem, results))
            for d in seeds
        ]
        await asyncio.gather(*tasks)
        await browser.close()

    # Summary for convenience
    (DATA_DIR / "index.json").write_bytes(
        orjson.dumps(results, option=orjson.OPT_INDENT_2)
    )

if __name__ == "__main__":
    asyncio.run(main())
