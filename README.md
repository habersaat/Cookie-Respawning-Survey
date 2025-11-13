# Cookie Respawning Survey

A lightweight crawler to detect cookie/localStorage respawn behavior on popular websites.

## Setup
```bash
python3 -m venv env
source env/bin/activate
pip3 install -r requirements.txt
python3 -m playwright install chromium
```

Stage 1 — Consent Banner Scanner

Scans a large list of domains and detects whether a cookie banner is visible, and if it includes Reject, Accept, or Manage Preferences options.

```bash
START_OFFSET=0 APPEND_MODE=1 TOP_N=50000 MAX_CONCURRENCY=8 python3 scanner/consent_scan.py
python3 scanner/make_seeds.py
```

Stage 2 — Cookie Respawn Survey

Performs two visits (before and after clearing cookies/localStorage) to detect whether tracking identifiers respawn.

## Run
```bash
MAX_CONCURRENCY=3 python3 crawler/crawl.py
python3 analysis/diff.py > data/respawn_summary.json
python3 analysis/plot.py
```