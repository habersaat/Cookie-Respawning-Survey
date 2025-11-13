import json, pathlib, glob, hashlib, sys

RUN_DIR = pathlib.Path(__file__).resolve().parents[1] / "data" / "runs"

# ---------------- Helpers for domains / parties ----------------

def normalize_domain(d):
    if not d:
        return ""
    d = d.strip().lower()
    while d.startswith("."):
        d = d[1:]
    return d

def is_first_party(site_domain: str, cookie_domain: str) -> bool:
    """
    Rough heuristic:
      - normalize both
      - first-party if they are equal, or one is a subdomain of the other
    """
    s = normalize_domain(site_domain)
    c = normalize_domain(cookie_domain)
    if not s or not c:
        return False
    if s == c:
        return True
    return s.endswith("." + c) or c.endswith("." + s)

# ---------------- ID extraction helpers ----------------

def build_id_map(snap, default_domain: str):
    """
    From a snapshot dict, build a mapping:

      key -> info

    where:
      key  = (kind, scope, name, value)
      info = {
        "kind": "cookie" | "localStorage",
        "scope": <cookie domain or site domain>,
        "name": <name/key>,
        "value": <string value>
      }
    """
    id_map = {}
    if not isinstance(snap, dict):
        return id_map

    # cookies
    cookies = snap.get("cookies") or []
    if isinstance(cookies, list):
        for c in cookies:
            if not isinstance(c, dict):
                continue
            name = c.get("name")
            value = c.get("value")
            if name is None or value is None:
                continue
            scope = c.get("domain") or default_domain
            key = ("cookie", str(scope), str(name), str(value))
            id_map[key] = {
                "kind": "cookie",
                "scope": str(scope),
                "name": str(name),
                "value": str(value),
            }

    # localStorage
    ls_items = snap.get("localStorage") or {}
    if isinstance(ls_items, dict):
        for k, v in ls_items.items():
            if k is None or v is None:
                continue
            scope = default_domain
            key = ("localStorage", str(scope), str(k), str(v))
            id_map[key] = {
                "kind": "localStorage",
                "scope": str(scope),
                "name": str(k),
                "value": str(v),
            }

    return id_map

def extract_ids(snap, default_domain: str):
    """
    Convenience wrapper to get just the set of keys from build_id_map.
    """
    id_map = build_id_map(snap, default_domain)
    return set(id_map.keys()), id_map

BORING_VALUES = {
    "en", "en-us", "en-gb",
    "true", "false", "1", "0", "yes", "no",
    "accepted", "declined", "rejected", "allow", "deny",
    "necessary", "functional", "performance", "strictly-necessary",
}

def looks_identifier_like(name: str, value: str) -> bool:
    """
    Heuristic to decide if a value looks like a user identifier rather than a
    simple flag or language code.

    Conservative: length threshold + mixed character classes.
    """
    if value is None:
        return False
    v = str(value).strip()
    if len(v) < 8:
        return False
    if v.lower() in BORING_VALUES:
        return False

    has_digit = any(c.isdigit() for c in v)
    has_lower = any(c.islower() for c in v)
    has_upper = any(c.isupper() for c in v)
    has_punct = any(c in "-_=.:/" for c in v)

    classes = sum([has_digit, has_lower, has_upper, has_punct])
    return classes >= 2

def hash_value_prefix(value: str, prefix_len: int = 16, hash_len: int = 16):
    """
    Return a small, analysis-friendly representation of a value:
      - a short prefix of the raw value (for "shape")
      - a truncated SHA1 hash (for equality checks without full value)
    """
    if value is None:
        return "", ""
    v = str(value)
    prefix = v[:prefix_len]
    h = hashlib.sha1(v.encode("utf-8")).hexdigest()[:hash_len]
    return prefix, h

# ---------------- File-level processing ----------------

def check_file(path: pathlib.Path):
    # skip rolled-up index file
    if path.name == "index.json":
        return None

    try:
        obj = json.loads(path.read_text())
    except Exception as e:
        print(f"[skip] {path.name}: json error: {e}", file=sys.stderr)
        return None

    if not isinstance(obj, dict):
        print(f"[skip] {path.name}: expected dict, got {type(obj).__name__}", file=sys.stderr)
        return None

    domain = obj.get("domain") or path.stem

    first = obj.get("first") or {}
    after_clear = obj.get("after_clear") or {}
    post = obj.get("post_clear") or {}

    # Require the full three-stage pipeline to have run
    if not (isinstance(first, dict) and isinstance(after_clear, dict) and isinstance(post, dict)):
        print(f"[skip] {path.name}: missing first/after_clear/post_clear blocks", file=sys.stderr)
        return None

    if not (first.get("ok") and post.get("ok")):
        print(
            f"[skip] {path.name}: run not ok (first_ok={first.get('ok')}, post_ok={post.get('ok')})",
            file=sys.stderr,
        )
        return None

    s1 = first.get("snapshot") or {}
    s2 = after_clear.get("snapshot") or {}
    s3 = post.get("snapshot") or {}

    A, A_map = extract_ids(s1, domain)  # initial
    B, B_map = extract_ids(s2, domain)  # immediately after clear
    C, C_map = extract_ids(s3, domain)  # post-clear revisit

    # Strict respawn definition:
    #   present in S1, removed by clear (not in S2), and present again in S3
    respawn_any_keys = (A & C) - B

    # Break down by type
    respawn_any_cookie = [k for k in respawn_any_keys if k[0] == "cookie"]
    respawn_any_ls = [k for k in respawn_any_keys if k[0] == "localStorage"]

    # ID-like subset
    respawn_id_like_keys = []
    for key in respawn_any_keys:
        kind, scope, name, value = key
        if looks_identifier_like(name, value):
            respawn_id_like_keys.append(key)

    respawn_id_like_cookie = [k for k in respawn_id_like_keys if k[0] == "cookie"]
    respawn_id_like_ls = [k for k in respawn_id_like_keys if k[0] == "localStorage"]

    # First-party vs third-party breakdown for id-like subset
    id_like_fp_cookie = [k for k in respawn_id_like_cookie if is_first_party(domain, k[1])]
    id_like_tp_cookie = [k for k in respawn_id_like_cookie if not is_first_party(domain, k[1])]
    id_like_fp_ls = [k for k in respawn_id_like_ls if is_first_party(domain, k[1])]
    id_like_tp_ls = [k for k in respawn_id_like_ls if not is_first_party(domain, k[1])]

    # ---------------- Sample respawned IDs for inspection ----------------
    # Just a small, human-friendly sample of "what exactly respawned".
    samples_any = []
    samples_id_like = []

    def make_sample_entry(key):
        kind, scope, name, value = key
        # Prefer info from post-clear snapshot (C_map), fall back to first (A_map)
        m = C_map.get(key) or A_map.get(key) or {
            "kind": kind,
            "scope": scope,
            "name": name,
            "value": value,
        }
        v = m["value"]
        prefix, hv = hash_value_prefix(v)
        return {
            "kind": m["kind"],               # cookie / localStorage
            "scope": m["scope"],             # cookie domain or site domain
            "name": m["name"],               # cookie name or LS key
            "value_len": len(str(v)),
            "value_prefix": prefix,          # first few chars (for shape)
            "value_hash": hv,                # truncated SHA1
            "first_party": is_first_party(domain, m["scope"]),
            "id_like": looks_identifier_like(m["name"], v),
        }

    # Limit how many we store per site to keep summary manageable
    MAX_SAMPLES_PER_SITE = 5

    for key in list(respawn_any_keys)[:MAX_SAMPLES_PER_SITE]:
        samples_any.append(make_sample_entry(key))

    for key in list(respawn_id_like_keys)[:MAX_SAMPLES_PER_SITE]:
        samples_id_like.append(make_sample_entry(key))

    # ---------------- Consent + reject metadata ----------------
    consent_visible_first = bool(first.get("consent_visible"))
    consent_visible_post = bool(post.get("consent_visible"))
    consent_first = first.get("consent_action")
    consent_post = post.get("consent_action")

    # These fields come from crawl.py, and if missing, they default to False
    reject_attempted_first = bool(first.get("reject_attempted"))
    reject_succeeded_first = bool(first.get("reject_succeeded"))
    reject_attempted_post = bool(post.get("reject_attempted"))
    reject_succeeded_post = bool(post.get("reject_succeeded"))

    reject_succeeded_both = reject_succeeded_first and reject_succeeded_post

    # Key flags tying respawn to successful rejection
    respawn_any = len(respawn_any_keys) > 0
    respawn_despite_reject_first = respawn_any and reject_succeeded_first
    respawn_despite_reject_both = respawn_any and reject_succeeded_both

    row = {
        "domain": domain,

        # High-level respawn flags
        "respawn_any": respawn_any,
        "respawn_any_count": len(respawn_any_keys),
        "respawn_any_cookie_count": len(respawn_any_cookie),
        "respawn_any_localStorage_count": len(respawn_any_ls),

        "respawn_id_like": len(respawn_id_like_keys) > 0,
        "respawn_id_like_count": len(respawn_id_like_keys),
        "respawn_id_like_cookie_count": len(respawn_id_like_cookie),
        "respawn_id_like_localStorage_count": len(respawn_id_like_ls),

        # First-party vs third-party breakdown for id-like subset
        "respawn_id_like_firstparty_cookie_count": len(id_like_fp_cookie),
        "respawn_id_like_thirdparty_cookie_count": len(id_like_tp_cookie),
        "respawn_id_like_firstparty_localStorage_count": len(id_like_fp_ls),
        "respawn_id_like_thirdparty_localStorage_count": len(id_like_tp_ls),

        # Snapshot sizes
        "first_count": len(A),
        "after_clear_count": len(B),
        "post_clear_count": len(C),

        # Consent info (as before)
        "consent_visible_first": consent_visible_first,
        "consent_visible_post": consent_visible_post,
        "consent_first": consent_first,
        "consent_post": consent_post,

        # reject attempt / success metadata
        "reject_attempted_first": reject_attempted_first,
        "reject_succeeded_first": reject_succeeded_first,
        "reject_attempted_post": reject_attempted_post,
        "reject_succeeded_post": reject_succeeded_post,
        "reject_succeeded_both": reject_succeeded_both,

        # did respawn occur despite a successful reject?
        "respawn_despite_reject_first": respawn_despite_reject_first,
        "respawn_despite_reject_both": respawn_despite_reject_both,

        "file": path.name,

        # Sample of what actually respawned
        "respawn_any_samples": samples_any,
        "respawn_id_like_samples": samples_id_like,
    }

    return row

def main():
    rows = []
    for fp in glob.glob(str(RUN_DIR / "*.json")):
        res = check_file(pathlib.Path(fp))
        if res:
            rows.append(res)

    # Sort by "id-like respawners" first, then any respawners, then by domain
    rows.sort(
        key=lambda r: (
            -int(r["respawn_id_like"]),
            -int(r["respawn_any"]),
            r["domain"],
        )
    )

    print(json.dumps(rows, indent=2))

if __name__ == "__main__":
    main()
