# CyberPulse — Engineering Learning Log

Beginner-friendly record of architecture decisions, technologies, errors, and solutions.

---

## Phase 02: Reusable Integration, Schema & Live Data Engineering (2026-12-09)
### Key Learnings
1. **Why RFC 5737 test IPs (`198.51.100.x`) returned `None` in GeoIP extraction:** Python's `ipaddress` module marks documentation ranges (`198.51.100.0/24`) as `is_private=True`. That's actually helpful in production because documentation/private IPs don't have real-world hosting geography.
2. **Why `xmax = 0` in PostgreSQL `ON CONFLICT DO UPDATE`:** In PostgreSQL, `RETURNING (xmax = 0) AS is_insert` tells us in a single query whether a row was newly inserted (`True`) or updated (`False`), so we can accurately count `records_inserted` vs. `records_updated` without extra `SELECT` round-trips.
3. **Why we separate `dim_indicator` from `fact_indicator_observation`:** If the same malicious URL is seen 10 times across 10 polling runs, `dim_indicator` still has **1** unique indicator, while `fact_indicator_observation` logs **10** sightings. That way, dashboards never inflate unique threat counts!
4. **Why `cyberpulse_ingest` and `cyberpulse_reader` are separate database roles:** The ingestion pipeline needs `INSERT`/`UPDATE`, whereas Power BI DirectQuery only needs `SELECT`. Separating them follows the Principle of Least Privilege.

## Phase 02B: Blocker Assessment & Analytical View Verification (2026-12-09)
- **Read-Only `C:\` Storage Audit:** Identified `1.71 GB` in `AppData\Local\pip`, `1.44 GB` in `AppData\Local\npm-cache`, `0.61 GB` in `AppData\Local\Temp`, `4.96 GB` in `Downloads`, and `1.64 GB` in `AppData\Local\Docker` — safe cleanup targets to recover `8–10+ GB` before installing Power BI Desktop.
- **Analytical Correctness Check:** Added `vw_unique_indicators` and `vw_ioc_daily_trend` to `sql/003_views_and_indexes.sql` so historical trend charts always use `source_reported_at_utc` and observation counts never inflate unique indicator counts.

## Live Ingestion & Calendar Seed Milestone (2026-12-09)
- **All 3 Live Feeds Verified (`HTTP 200 OK`):**
  - `cisa_kev`: `1,815` exploited CVEs (`2021-11-03` to `2026-12-07`).
  - `urlhaus`: `100` recent malicious URLs (`200` total source records; `299` online / `1` offline status snapshots).
  - `threatfox` (7-day pull): `20,503` received (`17,913` inserted, `2,587` updated, `3` rejected).
  - **Total Canonical Unique Indicators (`dim_indicator`):** `20,693`.
- **Calendar Dimension Fix (`dim_date`):** Seeded `2,556` dates (`2021-01-01` to `2027-12-31`) so historical KEV CVEs and 7-day ThreatFox IOCs join cleanly in Power BI DirectQuery without `(Blank)` dates.

## V2 Phase 1: SQL Analytics, Statistical Intelligence & FastAPI (2026-12-10)
### Key Concepts Implemented
1. **`ROW_NUMBER()` for Latest URL Status (`vw_latest_url_status`):** Instead of counting every historical snapshot (which would double-count an `online` URL polled twice), we partition by `source_record_id`, order by `captured_at_utc DESC`, and filter `WHERE rn = 1`.
2. **Window Functions & Minimum Sample Guard (`vw_ioc_temporal_stats`):** Computes a 7-day moving average (`ROWS BETWEEN 6 PRECEDING AND CURRENT ROW`), day-over-day growth via `LAG()`, and rolling z-score (`(x - mean) / stddev`). When fewer than 7 days of samples exist (`sample_days_7d < 7`), `anomaly_status` explicitly returns `'INSUFFICIENT_DATA'` rather than producing misleading statistics.
3. **Pareto Concentration (`vw_malware_pareto`):** Uses cumulative window sums (`SUM(...) OVER (ORDER BY unique_indicators DESC)`) to show how a small number of malware families account for the majority of reported IOCs.
4. **Read-Only FastAPI Layer (`src/cyberpulse/api.py`):** Exposes `/health`, `/api/summary`, `/api/feed-status`, `/api/threats`, `/api/analytics/trends`, `/api/analytics/malware`, `/api/vulnerabilities`, and `/docs` using `cyberpulse_reader`, parameterized `%s` queries, pagination (`limit`/`offset`), and defanged indicators (`hxxp://`, `[.]`).

## V2 Phase 3: Deployment, FastAPI Operations & Academic Delivery (2026-12-10)
- **Port Isolation (`8050` for FastAPI, `5434` for Docker DB):** Live testing caught another local process holding port `8000`; moved CyberPulse FastAPI to `127.0.0.1:8050` and configured Docker Compose `full-stack` PostgreSQL on `5434` so native PostgreSQL 19 (`5433`) is never disturbed.
- **Native PowerShell Automation:** Added `scripts/start-cyberpulse.ps1`, `scripts/stop-cyberpulse.ps1`, and `scripts/check-health.ps1` with PID tracking to prevent duplicate scheduler/API instances.
- **Docker Status:** Docker CLI `29.9.3` is installed, but Docker Desktop daemon is stopped (`C:` has `1.32 GB` free), so native Windows deployment (`5433` + `.venv` + `:8050`) is the active verified runtime.
