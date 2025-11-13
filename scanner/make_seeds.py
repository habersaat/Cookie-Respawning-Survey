import csv, argparse, pathlib, re

SCAN_CSV  = pathlib.Path(__file__).resolve().parents[1] / "data" / "consent_scan.csv"
OUT_SEEDS = pathlib.Path(__file__).resolve().parents[1] / "data" / "seeds.txt"

ERROR_TOKENS = (
    "blocked", "captcha", "timeout", "nav-timeout", "forbidden",
    "targetclosederror", "exception", "access denied", "verify you are human"
)

def truthy(x):
    s = str(x).strip().lower()
    return s in ("true","1","yes","y")

def falsy_or_blank_error(x):
    """Return True if 'error' cell should be treated as 'no real error'."""
    if x is None:
        return True
    s = str(x).strip()
    if s == "":
        return True
    if s.lower() in ("false","0","no","none"):
        return True
    return False

def real_error_value(row):
    """Extract a meaningful error string even if the CSV has extra columns."""
    # Prefer named 'error' if it's present
    err = row.get("error")
    if not falsy_or_blank_error(err):
        return str(err).strip()

    # Some runs added more columns without updating the header, extra values land under key None
    extras = row.get(None) or []
    # scan extras for any token that looks like a real error
    for v in extras:
        if any(tok in str(v).lower() for tok in ERROR_TOKENS):
            return str(v).strip()
    # If nothing looks like an error, treat as no error
    return ""

def banner_present(row, mode: str):
    """Decide if a banner is 'present' for seeding.
       strict  = require visible=True
       lenient = visible or cmp_dom or cmp_script
    """
    vis = truthy(row.get("visible"))
    if mode == "strict":
        return vis
    cmp_dom    = truthy(row.get("cmp_dom"))
    cmp_script = truthy(row.get("cmp_script"))
    # Some messy CSVs might have cmp flags in extras, so attempt a best-effort parse.
    extras = row.get(None) or []
    # If extras length matches 2 booleans at the end, try to detect them heuristically
    for v in extras:
        sv = str(v).strip().lower()
        if sv in ("true","false"):
            pass
    return vis or cmp_dom or cmp_script

def row_has_actions(row, require_reject: bool, allow_accept_or_prefs: bool):
    has_reject = truthy(row.get("has_reject"))
    has_accept = truthy(row.get("has_accept"))
    has_prefs  = truthy(row.get("has_prefs"))
    if require_reject:
        return has_reject
    if allow_accept_or_prefs:
        return has_reject or has_accept or has_prefs
    return has_reject

def iter_rows_preferred(rows, prefer_latest: bool):
    return reversed(rows) if prefer_latest else iter(rows)

def main():
    ap = argparse.ArgumentParser(description="Build data/seeds.txt from consent_scan.csv (robust to schema drift)")
    # visibility mode
    ap.add_argument("--visible-mode", choices=["strict","lenient"], default="strict",
                    help="strict=require visible=True; lenient=visible or cmp_dom or cmp_script (default: strict)")
    # action filters
    ap.add_argument("--require-reject", dest="require_reject", action="store_true",
                    help="Keep only rows with has_reject=True (default: off).")
    ap.add_argument("--no-require-reject", dest="require_reject", action="store_false")
    ap.set_defaults(require_reject=False)

    ap.add_argument("--allow-accept-or-prefs", dest="allow_accept_or_prefs", action="store_true",
                    help="Allow accept or prefs in lieu of reject (default: on).")
    ap.add_argument("--no-allow-accept-or-prefs", dest="allow_accept_or_prefs", action="store_false")
    ap.set_defaults(allow_accept_or_prefs=True)

    # error handling
    ap.add_argument("--exclude-errors", dest="exclude_errors", action="store_true",
                    help="Drop rows with real errors (blocked/captcha/timeout/exception). Default: on.")
    ap.add_argument("--include-errors", dest="exclude_errors", action="store_false")
    ap.set_defaults(exclude_errors=True)

    # latest/first
    ap.add_argument("--prefer-latest", dest="prefer_latest", action="store_true",
                    help="Prefer the most recent row per domain (default: on).")
    ap.add_argument("--prefer-first", dest="prefer_latest", action="store_false")
    ap.set_defaults(prefer_latest=True)

    ap.add_argument("--limit", type=int, default=1000, help="Max domains to output (default: 1000).")
    ap.add_argument("--dry-run", action="store_true", help="Print counts but do not write seeds.txt")
    args = ap.parse_args()

    if not SCAN_CSV.exists():
        print(f"Missing {SCAN_CSV}")
        return

    rows = list(csv.DictReader(SCAN_CSV.open()))
    seen = set()
    kept = []

    # Diagnostics
    total_rows = len(rows)
    vis_true = sum(1 for r in rows if truthy(r.get("visible")))
    print(f"[make_seeds] rows={total_rows} visible_true={vis_true}")

    for r in iter_rows_preferred(rows, args.prefer_latest):
        domain = (r.get("domain") or "").strip().lower()
        if not domain or domain in seen:
            continue

        # decide error
        err = real_error_value(r)
        if args.exclude_errors and err:
            continue

        # banner presence under chosen mode
        if not banner_present(r, args.visible_mode):
            continue

        # action buttons filter
        if not row_has_actions(r, args.require_reject, args.allow_accept_or_prefs):
            continue

        kept.append(domain)
        seen.add(domain)

    if args.limit:
        kept = kept[:args.limit]

    if args.dry_run:
        print(f"[make_seeds] kept={len(kept)} (dry-run)")
        return

    OUT_SEEDS.parent.mkdir(parents=True, exist_ok=True)
    OUT_SEEDS.write_text("\n".join(kept) + ("\n" if kept else ""))
    print(f"Wrote {len(kept)} domains to {OUT_SEEDS}")

if __name__ == "__main__":
    main()
