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
