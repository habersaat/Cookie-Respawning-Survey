"""
scanner/consent_scan.py

Stage-1 consent/banner detector (HEADFUL by default for reliability).

Usage:
  # default headful, 5000 top sites
  TOP_N=5000 MAX_CONCURRENCY=8 python3 scanner/consent_scan.py

  # headless run
  HEADLESS=1 TOP_N=2000 python3 scanner/consent_scan.py

  # resume from an offset and APPEND to existing CSV instead of overwriting
  START_OFFSET=1600 APPEND_MODE=1 TOP_N=50000 MAX_CONCURRENCY=8 python3 scanner/consent_scan.py
"""
import os
import io
import csv
import json
import zipfile
import random
import asyncio
import urllib.request
import pathlib
import re
from datetime import datetime, timezone

from playwright.async_api import async_playwright

# ---------------- Config ----------------
HEADLESS = os.getenv("HEADLESS", "0") in ("1", "true", "True")  # default headful (0)
MAX_CONCURRENCY = int(os.getenv("MAX_CONCURRENCY", "8"))
TOP_N = int(os.getenv("TOP_N", "5000"))
PAGE_NAV_TIMEOUT_MS = int(os.getenv("PAGE_NAV_TIMEOUT_MS", str(25_000)))
PLAYWRIGHT_TIMEOUT_MS = int(os.getenv("PLAYWRIGHT_TIMEOUT_MS", str(6_000)))
CONSENT_HUNT_MS = int(os.getenv("CONSENT_HUNT_MS", str(4_000)))

# resume/append controls
START_OFFSET = int(os.getenv("START_OFFSET", "0"))  # num of domains to skip from the top list
APPEND_MODE = os.getenv("APPEND_MODE", "0") in ("1", "true", "True")

DATA_DIR = pathlib.Path(__file__).resolve().parents[1] / "data"
OUT_CSV   = DATA_DIR / "consent_scan.csv"
OUT_NOUI  = DATA_DIR / "consent_no_banner.txt"
OUT_BLOCK = DATA_DIR / "consent_blocked.txt"
OUT_STATS = DATA_DIR / "consent_scan_stats.json"
LOCAL_SEEDS = DATA_DIR / "scan_seeds.txt"

# Brand boost to make sure household names appear
PREFERRED_BRANDS = [
    "nytimes.com","theguardian.com","bbc.com","cnn.com","reuters.com","washingtonpost.com",
    "walmart.com","target.com","bestbuy.com","costco.com","macys.com","nike.com","adidas.com",
    "etsy.com","imdb.com","yelp.com","tripadvisor.com","booking.com","expedia.com","airbnb.com",
    "zillow.com","indeed.com","spotify.com","buzzfeed.com","usatoday.com","theverge.com",
    "techcrunch.com","wired.com","weather.com","accuweather.com","cars.com","autotrader.com",
    "apple.com","microsoft.com","amazon.com","ebay.com","pinterest.com","instagram.com",
    "twitter.com","facebook.com","linkedin.com","netflix.com","hulu.com","disneyplus.com"
]

# ---------------- Domain filtering ----------------
CONSUMER_TLDS = (".com",".org",".net",".co",".io",".co.uk",".de",".fr",".es",".it",".nl",".ca",".au",".jp",".br",".in")
INFRA_SUBSTR = (
    "googleapis","gstatic","googleusercontent","doubleclick","fbcdn","cloudfront",
    "akamai","akamaized","fastly",".cloudflare","workers.dev","edgekey",".edgesuite",
    "windowsupdate","microsoftonline","office365","apple-dns","verizon",".cdn.",
    "safebrowsing","metrics.","telemetry","status.","api.","apis.","static.","video.",
    "gtld-servers","dns.","dns1.","dns2.","ns1.","ns2.","blob.core.windows.net",
    "s3.amazonaws.com","elasticbeanstalk",".azurewebsites.net",".apps.googleusercontent.com"
)

def filter_consumer_domains(domains):
    cleaned, seen = [], set()
    for d in domains:
        d = d.lower().strip()
        if not d:
            continue
        if d.startswith("www."):
            d = d[4:]
        if not any(d.endswith(t) for t in CONSUMER_TLDS):
            continue
        if any(s in d for s in INFRA_SUBSTR):
            continue
        if d not in seen:
            seen.add(d)
            cleaned.append(d)
    return cleaned

# ---------------- Patterns ----------------
REJECT_LABELS = [
    re.compile(r"reject all", re.I),
    re.compile(r"reject.*cookies", re.I),
    re.compile(r"\bdecline\b", re.I),
    re.compile(r"only(?:\s+)?necessary", re.I),
    re.compile(r"reject non[-\s]?essential", re.I),
    re.compile(r"do not sell", re.I),
    re.compile(r"reject\s+non", re.I),
    # DE / FR / ES / IT / NL
    re.compile(r"alles ablehnen", re.I),
    re.compile(r"nur notwendige", re.I),
    re.compile(r"refuser tout|tout refuser", re.I),
    re.compile(r"rejet(er)?", re.I),
    re.compile(r"rechazar todo", re.I),
    re.compile(r"solo necesarios", re.I),
    re.compile(r"rifiuta tutto", re.I),
    re.compile(r"alle weigeren", re.I),
]
ACCEPT_LABELS = [
    re.compile(r"accept all", re.I),
    re.compile(r"\bagree\b", re.I),
    re.compile(r"allow all", re.I),
    re.compile(r"consent.*all", re.I),
    re.compile(r"accept cookies", re.I),
    # DE / FR / ES / IT / NL
    re.compile(r"alles akzeptieren|alle zulassen", re.I),
    re.compile(r"tout accepter", re.I),
    re.compile(r"aceptar todo", re.I),
    re.compile(r"accetta tutto", re.I),
    re.compile(r"alles accepteren", re.I),
]
PREFS_LABELS = [
    re.compile(r"manage preferences?", re.I),
    re.compile(r"cookie settings?", re.I),
    re.compile(r"customi[sz]e", re.I),
    re.compile(r"manage cookie", re.I),
    # DE / FR / ES / IT / NL
    re.compile(r"einstellungen|präferenzen", re.I),
    re.compile(r"g[ée]rer les pr[ée]f[ée]rences|param(è|e)tres", re.I),
    re.compile(r"configurar|preferencias", re.I),
    re.compile(r"impostazioni|preferenze", re.I),
    re.compile(r"instellingen|voorkeuren", re.I),
]
BLOCK_PATTERNS = [
    re.compile(r"\baccess blocked\b", re.I),
    re.compile(r"\bforbidden\b", re.I),
    re.compile(r"\b(bot|robot)\b", re.I),
    re.compile(r"\bcaptcha\b", re.I),
    re.compile(r"\bverify you are human\b", re.I),
]

# CMP signatures (network + DOM)
CMP_SCRIPT_SIGS = (
    "cdn.cookielaw.org",        # OneTrust
    "consent.cookiebot.com",    # Cookiebot
    "cmp.quantcast.com",        # Quantcast Choice
    "sdk.privacy-center.org",   # Didomi (varies)
    "consentmanager.net",       # Consentmanager
    "trustarc.com", "truste.com",
)
CMP_DOM_SIGS = (
    "#onetrust-banner-sdk",
    "#onetrust-consent-sdk",
    "#didomi-host", "#didomi-notice",
    "#qc-cmp2-container",
    "#truste-consent-track",
    "#cookiebanner", "#cookie-consent", ".cookie-consent",
    "[id*='cookie'][class*='consent']",
)

# ---------------- Helpers ----------------
def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def safe_makedirs(p: pathlib.Path):
    p.parent.mkdir(parents=True, exist_ok=True)

# ---------------- Seed loading ----------------
def download_tranco_top_n(n=TOP_N):
    """
    Try to download a Tranco list. If that fails, fall back to Umbrella top list.
    Returns a list of domains (strings).
    """
    # Prefer local override if it exists
    if LOCAL_SEEDS.exists():
        out = []
        for line in LOCAL_SEEDS.read_text().splitlines():
            d = line.strip()
            if not d:
                continue
            d = d.lower()
            if d.startswith("www."):
                d = d[4:]
            out.append(d)
            if n and len(out) >= n:
                break
        return out

    tranco_urls = [
        "https://tranco-list.eu/top-1m.csv",
        "https://tranco-list.eu/top-1m.csv.zip",
    ]
    umbrella_urls = [
        f"http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.csv.zip",
        "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
    ]

    # Try Tranco
    for url in tranco_urls:
        try:
            with urllib.request.urlopen(url, timeout=20) as resp:
                blob = resp.read()
            if url.endswith(".zip"):
                with zipfile.ZipFile(io.BytesIO(blob)) as z:
                    name = next(nm for nm in z.namelist() if nm.endswith(".csv"))
                    with z.open(name) as f:
                        rdr = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
                        domains = []
                        for row in rdr:
                            if not row:
                                continue
                            dom = (row[0] if len(row) == 1 else (row[1] if len(row) > 1 else row[0])).strip().lower()
                            if dom.startswith("www."):
                                dom = dom[4:]
                            if dom:
                                domains.append(dom)
                            if n and len(domains) >= n:
                                break
                        if domains:
                            return domains[:n]
            else:
                txt = blob.decode("utf-8", errors="ignore")
                domains = []
                for line in txt.splitlines():
                    if not line.strip():
                        continue
                    parts = [p.strip() for p in line.split(",")]
                    dom = parts[-1].lower()
                    if dom.startswith("www."):
                        dom = dom[4:]
                    domains.append(dom)
                    if n and len(domains) >= n:
                        break
                if domains:
                    return domains[:n]
        except Exception:
            continue

    # Fallback Umbrella
    for url in umbrella_urls:
        try:
            with urllib.request.urlopen(url, timeout=20) as resp:
                blob = resp.read()
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                name = next(nm for nm in z.namelist() if nm.endswith(".csv"))
                with z.open(name) as f:
                    rdr = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
                    domains = []
                    for row in rdr:
                        if not row:
                            continue
                        dom = (row[1] if len(row) > 1 else row[0]).strip().lower()
                        if dom.startswith("www."):
                            dom = dom[4:]
                        if dom:
                            domains.append(dom)
                        if n and len(domains) >= n:
                            break
                    if domains:
                        return domains[:n]
        except Exception:
            continue

    # Last-resort tiny default so we have smth
    return [
        "nytimes.com","theguardian.com","cnn.com","bbc.com","reuters.com",
        "walmart.com","target.com","amazon.com","ebay.com","facebook.com"
    ][:n]

# ---------------- Page analysis helpers ----------------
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
    # Generic tag scans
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
                    return True
    return False

async def any_role_button(root, patterns):
    # Role-based scans
    for rx in patterns:
        try:
            loc = root.get_by_role("button", name=rx, exact=False)
            if await loc.count() > 0:
                return True
        except Exception:
            pass
    return False

async def any_in_page_or_iframes(page, patterns) -> bool:
    # Role-first
    if await any_role_button(page, patterns):
        return True
    for fr in page.frames:
        try:
            if await any_role_button(fr, patterns):
                return True
        except Exception:
            continue
    # Fallback to tag scans
    if await scan_for_buttons(page, patterns):
        return True
    for fr in page.frames:
        try:
            if await scan_for_buttons(fr, patterns):
                return True
        except Exception:
            continue
    return False

async def progressive_detect(page, max_ms=CONSENT_HUNT_MS):
    step = 400
    loops = max_ms // step
    has_reject = has_accept = has_prefs = False
    for _ in range(loops):
        try:
            r = await any_in_page_or_iframes(page, REJECT_LABELS)
            a = await any_in_page_or_iframes(page, ACCEPT_LABELS)
            p = await any_in_page_or_iframes(page, PREFS_LABELS)
        except Exception:
            r = a = p = False
        has_reject |= bool(r)
        has_accept |= bool(a)
        has_prefs  |= bool(p)
        if r or a or p:
            return True, has_reject, has_accept, has_prefs
        try:
            await page.mouse.wheel(0, 800)  # gentle scroll
        except Exception:
            pass
        await page.wait_for_timeout(step)
    return False, has_reject, has_accept, has_prefs

async def wait_for_possible_banner_injection(page, ms=1200):
    try:
        await page.wait_for_timeout(ms // 3)
        if await page.locator(", ".join(CMP_DOM_SIGS)).count() > 0:
            return True
        await page.wait_for_timeout(ms // 3)
        if await page.locator(", ".join(CMP_DOM_SIGS)).count() > 0:
            return True
    except Exception:
        pass
    return False

# ---------------- Core detection ----------------
async def detect_consent(browser, domain: str):
    # Desktop EU-ish context
    ctx = await browser.new_context(
        viewport={"width": 1280, "height": 800},
        user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"),
        locale="en-GB",
        timezone_id="Europe/London",
    )
    # Stealth-ish
    await ctx.add_init_script("Object.defineProperty(navigator, 'language', {get: () => 'en-GB'})")
    await ctx.add_init_script("Object.defineProperty(navigator, 'languages', {get: () => ['en-GB','en']})")
    await ctx.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")
    await ctx.add_init_script("Object.defineProperty(navigator, 'plugins', {get: () => [1,2,3]})")
    ctx.set_default_timeout(PLAYWRIGHT_TIMEOUT_MS)

    page = await ctx.new_page()
    page.set_default_navigation_timeout(PAGE_NAV_TIMEOUT_MS)

    # CMP script sniff
    cmp_seen = {"script": False, "dom": False}
    page.on("request", lambda r: cmp_seen.__setitem__("script",
        cmp_seen["script"] or any(s in r.url for s in CMP_SCRIPT_SIGS)))

    out = {
        "domain": domain,
        "ts": now_utc(),
        "visible": False,
        "has_reject": False,
        "has_accept": False,
        "has_prefs": False,
        "cmp_script": False,
        "cmp_dom": False,
        "error": None,
    }

    base = f"https://{domain}"
    www  = f"https://www.{domain}" if not domain.startswith("www.") else base

    try:
        try:
            await page.goto(www, wait_until="domcontentloaded", timeout=PAGE_NAV_TIMEOUT_MS)
        except Exception:
            await page.goto(base, wait_until="domcontentloaded", timeout=PAGE_NAV_TIMEOUT_MS)
    except Exception:
        out["error"] = "nav-timeout"
        await ctx.close()
        return out

    # quick blocked/captcha check
    if await looks_blocked_or_captcha(page):
        out["error"] = "blocked/captcha"
        await ctx.close()
        return out

    # DOM signature probe before scanning
    try:
        if await page.locator(", ".join(CMP_DOM_SIGS)).count() > 0:
            cmp_seen["dom"] = True
    except Exception:
        pass

    # bounded wait for late injection
    await wait_for_possible_banner_injection(page, ms=1200)

    # progressive detect (no clicks)
    vis, r, a, p = await progressive_detect(page, max_ms=CONSENT_HUNT_MS)

    # Mobile fallback (some sites only prompt on mobile)
    if not (vis or cmp_seen["dom"]):
        try:
            await ctx.close()
            mctx = await browser.new_context(
                viewport={"width": 390, "height": 844},
                user_agent=("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
                            "Mobile/15E148 Safari/604.1"),
                locale="en-GB", timezone_id="Europe/London",
                is_mobile=True, has_touch=True
            )
            mpage = await mctx.new_page()
            try:
                try:
                    await mpage.goto(www, wait_until="domcontentloaded", timeout=PAGE_NAV_TIMEOUT_MS)
                except Exception:
                    await mpage.goto(base, wait_until="domcontentloaded", timeout=PAGE_NAV_TIMEOUT_MS)
                mvis, mr, ma, mp = await progressive_detect(mpage, max_ms=1200)
                if mvis:
                    vis, r, a, p = (True, mr, ma, mp)
            finally:
                await mctx.close()
            # Recreate desktop context for parity
            ctx = await browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/120.0.0.0 Safari/537.36"),
                locale="en-GB", timezone_id="Europe/London",
            )
        except Exception:
            pass

    out.update({
        "visible": bool(vis or cmp_seen["dom"]),
        "has_reject": bool(r),
        "has_accept": bool(a),
        "has_prefs":  bool(p),
        "cmp_script": bool(cmp_seen["script"]),
        "cmp_dom":    bool(cmp_seen["dom"]),
    })

    await ctx.close()
    return out

# ---------------- Worker with progress printing ----------------
async def worker(domains, browser, sem, results):
    async with sem:
        for d in domains:
            try:
                await asyncio.sleep(random.uniform(0.4, 1.2))  # light pacing
                res = await detect_consent(browser, d)
            except Exception as e:
                res = {"domain": d, "ts": now_utc(), "visible": False,
                       "has_reject": False, "has_accept": False, "has_prefs": False,
                       "cmp_script": False, "cmp_dom": False,
                       "error": f"exception:{e.__class__.__name__}"}

            # progress print
            count = len(results) + 1
            vis = "Y" if res.get("visible") else "N"
            rej = "Y" if res.get("has_reject") else "N"
            acc = "Y" if res.get("has_accept") else "N"
            err = res.get("error") or ""
            print(f"[{count:6d}] {d:<35} visible={vis} reject={rej} accept={acc} {err}")

            results.append(res)

            # Append to CSV after each domain for safety
            safe_makedirs(OUT_CSV)
            with open(OUT_CSV, "a", newline="") as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=["domain","ts","visible","has_reject","has_accept","has_prefs",
                                "cmp_script","cmp_dom","error"]
                )
                if f.tell() == 0:  # header if empty
                    writer.writeheader()
                writer.writerow(res)

def chunk(lst, n):
    for i in range(0, len(lst), n):
        yield lst[i:i+n]

# ---------------- Main ----------------
async def main():
    safe_makedirs(DATA_DIR)
    print(f"[{now_utc()}] Loading top {TOP_N} domains...")
    domains = download_tranco_top_n(TOP_N)
    # Prepend brands, then filter & dedupe
    domains = list(dict.fromkeys(PREFERRED_BRANDS + domains))
    domains = filter_consumer_domains(domains)

    # apply optional START_OFFSET so we can continue progress
    total_before_offset = len(domains)
    if START_OFFSET > 0:
        if START_OFFSET >= total_before_offset:
            print(f"[{now_utc()}] START_OFFSET={START_OFFSET} >= domain count ({total_before_offset}); nothing to do.")
            domains = []
        else:
            domains = domains[START_OFFSET:]
            print(
                f"[{now_utc()}] Applying START_OFFSET={START_OFFSET}, "
                f"skipping first {START_OFFSET} domains, "
                f"remaining={len(domains)}"
            )
    else:
        print(f"[{now_utc()}] Using {len(domains)} consumer-facing domains after filtering")

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=HEADLESS,
            args=["--disable-blink-features=AutomationControlled"],
        )
        results = []
        sem = asyncio.Semaphore(MAX_CONCURRENCY)

        # spawn workers - one domain per task, concurrency via semaphore
        tasks = [asyncio.create_task(worker(batch, browser, sem, results))
                 for batch in chunk(domains, 1)]
        await asyncio.gather(*tasks)
        await browser.close()

    # In APPEND_MODE we do NOT rewrite consent_scan.csv at the end as we already appended row-by-row during the run.
    if not APPEND_MODE:
        OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
        with OUT_CSV.open("w", newline="") as f:
            w = csv.DictWriter(
                f,
                fieldnames=["domain","ts","visible","has_reject","has_accept","has_prefs",
                            "cmp_script","cmp_dom","error"]
            )
            w.writeheader()
            for r in results:
                w.writerow(r)

    # lists for manual verification
    no_banner = [r["domain"] for r in results if not r["visible"] and not r["error"]]
    blocked   = [r["domain"] for r in results if r["error"] and "blocked" in r["error"]]
    OUT_NOUI.write_text("\n".join(no_banner) + ("\n" if no_banner else ""))
    OUT_BLOCK.write_text("\n".join(blocked) + ("\n" if blocked else ""))

    stats = {
        "total": len(results),
        "visible":     sum(1 for r in results if r["visible"]),
        "has_reject":  sum(1 for r in results if r["has_reject"]),
        "has_accept":  sum(1 for r in results if r["has_accept"]),
        "has_prefs":   sum(1 for r in results if r["has_prefs"]),
        "cmp_script":  sum(1 for r in results if r["cmp_script"]),
        "cmp_dom":     sum(1 for r in results if r["cmp_dom"]),
        "no_banner":   len(no_banner),
        "blocked":     len(blocked),
        "errors":      sum(1 for r in results if r["error"] and "blocked" not in r["error"]),
    }
    OUT_STATS.write_text(json.dumps(stats, indent=2))
    print(json.dumps(stats, indent=2))

if __name__ == "__main__":
    asyncio.run(main())
