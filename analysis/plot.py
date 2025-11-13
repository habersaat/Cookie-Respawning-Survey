"""
analysis/plot.py

Generate high-value plots about cookie respawning, with a focus on:
  - sites where we reject cookies but identifiers respawn anyway
  - first-party vs third-party, cookies vs localStorage
  - severity and mechanisms of respawn

Usage:
  python3 analysis/plot.py

Optionally set:
  RESPAWN_SUMMARY=/path/to/respawn_summary.json
"""

import os
import json
import pathlib
from collections import Counter, defaultdict

import matplotlib.pyplot as plt
import numpy as np

BASE_DIR = pathlib.Path(__file__).resolve().parents[1]
SUMMARY_PATH = pathlib.Path(
    os.getenv("RESPAWN_SUMMARY", BASE_DIR / "data" / "respawn_summary.json")
)
FIG_DIR = BASE_DIR / "data" / "plots"
FIG_DIR.mkdir(parents=True, exist_ok=True)


# ---------------- Helpers ----------------

def load_rows():
    with open(SUMMARY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def had_any_reject_attempt(row):
    return bool(row.get("reject_attempted_first") or row.get("reject_attempted_post"))


def had_any_reject_success(row):
    return bool(
        row.get("reject_succeeded_first")
        or row.get("reject_succeeded_post")
        or row.get("reject_succeeded_both")
    )


def classify_respawn_severity(row):
    """
    Classify a site into:
      - "no_respawn"
      - "benign_respawn"      (respawn, but no ID-like values)
      - "id_like_respawn"     (at least one ID-like respawn)
    """
    resp_any = bool(row.get("respawn_any"))
    resp_id = bool(row.get("respawn_id_like"))
    if not resp_any:
        return "no_respawn"
    if resp_id:
        return "id_like_respawn"
    return "benign_respawn"


def mask_reject_success(rows):
    return [r for r in rows if had_any_reject_success(r)]


def mask_respawn_after_reject(rows):
    """
    Rows where:
      - we had at least one successful reject
      - and we saw ID-like respawn
    """
    out = []
    for r in rows:
        if not had_any_reject_success(r):
            continue
        if not r.get("respawn_id_like"):
            continue
        out.append(r)
    return out


# ---------------- Plot 1 ----------------
def plot_reject_success_vs_respawn(rows):
    """
    Plot 1: Among sites where reject succeeded, how many:
      - had no respawn
      - had only benign respawn
      - had ID-like respawn
    """
    eligible = mask_reject_success(rows)
    counts = Counter()
    for r in eligible:
        sev = classify_respawn_severity(r)
        counts[sev] += 1

    labels = ["No respawn", "Benign respawn", "ID-like respawn"]
    keys = ["no_respawn", "benign_respawn", "id_like_respawn"]
    vals = [counts[k] for k in keys]

    fig, ax = plt.subplots(figsize=(6, 4))
    x = np.arange(len(labels))
    ax.bar(x, vals)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15)
    ax.set_ylabel("Number of sites")
    ax.set_title("Sites with successful reject: respawn outcomes")

    total = sum(vals) or 1
    for xi, v in zip(x, vals):
        pct = 100.0 * v / total
        ax.text(xi, v + 0.5, f"{v}\n({pct:.1f}%)", ha="center", va="bottom", fontsize=9)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "01_reject_success_vs_respawn.png", dpi=200)
    plt.close(fig)


# ---------------- Plot 2 ----------------
def plot_heatmap_reject_vs_severity(rows):
    """
    Plot 2: Heatmap of reject outcome × respawn severity.

    Rows:
      - "Reject succeeded"
      - "No successful reject"

    Columns:
      - "No respawn"
      - "Benign respawn"
      - "ID-like respawn"
    """
    row_labels = ["Reject succeeded", "No successful reject"]
    col_labels = ["No respawn", "Benign respawn", "ID-like respawn"]
    col_keys = ["no_respawn", "benign_respawn", "id_like_respawn"]

    mat = np.zeros((2, 3), dtype=int)

    for r in rows:
        r_idx = 0 if had_any_reject_success(r) else 1
        sev_key = classify_respawn_severity(r)
        c_idx = col_keys.index(sev_key)
        mat[r_idx, c_idx] += 1

    fig, ax = plt.subplots(figsize=(6, 4))
    im = ax.imshow(mat, cmap="Blues")

    # ticks and labels
    ax.set_xticks(np.arange(len(col_labels)))
    ax.set_xticklabels(col_labels, rotation=15)
    ax.set_yticks(np.arange(len(row_labels)))
    ax.set_yticklabels(row_labels)

    # annotate cells
    for i in range(mat.shape[0]):
        row_sum = mat[i].sum() or 1
        for j in range(mat.shape[1]):
            v = mat[i, j]
            pct = 100.0 * v / row_sum
            ax.text(j, i, f"{v}\n{pct:.1f}%", ha="center", va="center", fontsize=8)

    ax.set_title("Respawn severity vs. reject outcome")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "02_heatmap_reject_vs_severity.png", dpi=200)
    plt.close(fig)


# ---------------- Plot 3 ----------------
def plot_first_third_party_breakdown(rows):
    """
    Plot 3: First vs third party respawn, cookies vs localStorage,
    restricted to sites with at least one successful reject.
    """
    eligible = mask_reject_success(rows)

    total_first_cookie = sum(
        r.get("respawn_id_like_firstparty_cookie_count", 0) for r in eligible
    )
    total_third_cookie = sum(
        r.get("respawn_id_like_thirdparty_cookie_count", 0) for r in eligible
    )
    total_first_ls = sum(
        r.get("respawn_id_like_firstparty_localStorage_count", 0) for r in eligible
    )
    total_third_ls = sum(
        r.get("respawn_id_like_thirdparty_localStorage_count", 0) for r in eligible
    )

    labels = ["Cookies", "LocalStorage"]
    first_vals = [total_first_cookie, total_first_ls]
    third_vals = [total_third_cookie, total_third_ls]

    x = np.arange(len(labels))
    width = 0.35

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(x - width / 2, first_vals, width, label="First-party")
    ax.bar(x + width / 2, third_vals, width, label="Third-party")

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Total ID-like respawned identifiers")
    ax.set_title("First vs third party ID-like respawn (post-reject)")
    ax.legend()

    for xi, v in zip(x - width / 2, first_vals):
        ax.text(xi, v + 0.5, str(v), ha="center", va="bottom", fontsize=8)
    for xi, v in zip(x + width / 2, third_vals):
        ax.text(xi, v + 0.5, str(v), ha="center", va="bottom", fontsize=8)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "03_first_vs_third_party_respawn.png", dpi=200)
    plt.close(fig)


# ---------------- Plot 4 ----------------
def plot_severity_histogram(rows):
    """
    Plot 4: Histogram of number of ID-like respawned identifiers per site,
    restricted to sites where:
      - reject succeeded
      - ID-like respawn occurred
    """
    violators = mask_respawn_after_reject(rows)
    counts = [int(r.get("respawn_id_like_count", 0)) for r in violators if r.get("respawn_id_like_count", 0) > 0]
    if not counts:
        print("[WARN] No sites with ID-like respawn after reject; skipping histogram.")
        return

    max_val = max(counts)
    bins = range(1, max_val + 2)

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.hist(counts, bins=bins, align="left")
    ax.set_xlabel("ID-like respawned identifiers per site")
    ax.set_ylabel("Number of sites")
    ax.set_title("Severity of ID-like respawn (post-reject)")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "04_severity_histogram.png", dpi=200)
    plt.close(fig)


# ---------------- Plot 5 ----------------
def plot_mechanism_breakdown(rows):
    """
    Plot 5: Among sites with reject success + ID-like respawn,
    how many use:
      - cookies only
      - localStorage only
      - both
    """
    violators = mask_respawn_after_reject(rows)

    mech_counts = Counter()
    for r in violators:
        has_cookie = r.get("respawn_id_like_cookie_count", 0) > 0
        has_ls = r.get("respawn_id_like_localStorage_count", 0) > 0
        if has_cookie and has_ls:
            mech_counts["both"] += 1
        elif has_cookie:
            mech_counts["cookies_only"] += 1
        elif has_ls:
            mech_counts["localStorage_only"] += 1
        else:
            mech_counts["unknown"] += 1  # should be rare

    labels = ["Cookies only", "LocalStorage only", "Both", "Other/Unknown"]
    keys = ["cookies_only", "localStorage_only", "both", "unknown"]
    vals = [mech_counts[k] for k in keys]

    fig, ax = plt.subplots(figsize=(6, 4))
    x = np.arange(len(labels))
    ax.bar(x, vals)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15)
    ax.set_ylabel("Number of sites")
    ax.set_title("Storage mechanisms used for ID-like respawn (post-reject)")

    total = sum(vals) or 1
    for xi, v in zip(x, vals):
        pct = 100.0 * v / total
        ax.text(xi, v + 0.5, f"{v}\n({pct:.1f}%)", ha="center", va="bottom", fontsize=8)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "05_mechanism_breakdown.png", dpi=200)
    plt.close(fig)


# ---------------- Plot 6 ----------------
def plot_top_violators(rows, top_n=20):
    """
    Plot 6: Top-N most egregious violators:
      - at least one successful reject
      - ID-like respawn
    Sorted by respawn_id_like_count (descending).
    """
    violators = mask_respawn_after_reject(rows)
    violators = [
        r for r in violators
        if r.get("respawn_id_like_count", 0) > 0
    ]
    violators.sort(key=lambda r: r.get("respawn_id_like_count", 0), reverse=True)
    top = violators[:top_n]

    if not top:
        print("[WARN] No violators for top list; skipping.")
        return

    domains = [r["domain"] for r in top]
    counts = [int(r.get("respawn_id_like_count", 0)) for r in top]

    # Print a small text summary for the paper/talk
    print("\n=== Top violators (by ID-like respawn count, post-reject) ===")
    for d, c in zip(domains, counts):
        print(f"{d:40s}  {c} ID-like values respawned")

    fig, ax = plt.subplots(figsize=(10, 5))
    x = np.arange(len(domains))
    ax.bar(x, counts)
    ax.set_xticks(x)
    ax.set_xticklabels(domains, rotation=60, ha="right")
    ax.set_ylabel("ID-like respawned identifiers")
    ax.set_title(f"Top {len(domains)} domains: ID-like respawn after reject")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "06_top_violators.png", dpi=200)
    plt.close(fig)


# ---------------- Main ----------------
def main():
    print(f"[INFO] Loading summary from: {SUMMARY_PATH}")
    rows = load_rows()
    print(f"[INFO] Loaded {len(rows)} domains")

    # quick global stats
    total = len(rows)
    any_reject = sum(1 for r in rows if had_any_reject_attempt(r))
    any_reject_success = sum(1 for r in rows if had_any_reject_success(r))
    id_respawn_after_reject = len(mask_respawn_after_reject(rows))

    print(f"[STATS] Total domains: {total}")
    print(f"[STATS] Any reject attempted: {any_reject} ({any_reject/total*100:.1f}%)")
    print(f"[STATS] Any reject succeeded: {any_reject_success} ({any_reject_success/total*100:.1f}%)")
    print(
        f"[STATS] ID-like respawn after reject: "
        f"{id_respawn_after_reject} "
        f"({id_respawn_after_reject/max(any_reject_success,1)*100:.1f}% of sites with successful reject)"
    )

    plot_reject_success_vs_respawn(rows)
    plot_heatmap_reject_vs_severity(rows)
    plot_first_third_party_breakdown(rows)
    plot_severity_histogram(rows)
    plot_mechanism_breakdown(rows)
    plot_top_violators(rows, top_n=20)

    print(f"[INFO] Figures written to: {FIG_DIR}")


if __name__ == "__main__":
    main()
