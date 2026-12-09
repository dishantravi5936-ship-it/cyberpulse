# CyberPulse — Phase 01: Proposed Final Architecture

*Based strictly on verified Phase 01 components. No unnecessary FastAPI, Docker, React, or ML infrastructure.*

## 1. Recommended Technology Stack (With Justification)
- **Python `3.14` (`D:\cyberpulse\.venv`):** Verified; runs collectors, normalization, and scheduler with minimal footprint.
- **`httpx` + `pydantic`:** Verified; clean HTTP/2 timeouts, retries, and strict schema validation.
- **`APScheduler` (`3.11.3`):** Verified; lightweight in-process scheduler (avoids Docker/Celery/Airflow overhead on 16 GB RAM).
- **`psycopg[binary]` (`3.3.10`):** Verified; modern PostgreSQL 18 driver for idempotent `ON CONFLICT` upserts.
- **PostgreSQL `18.3-3`:** Already installed & running locally; supports DirectQuery, star-schema views, and `TIMESTAMPTZ`.
- **`geoip2` (`5.4.0`, optional):** Verified; offline `.mmdb` IP-to-country/ASN enrichment (no external per-IP API rate limits).
- **Power BI Desktop (`PBIP + PBIR + TMDL`) + `DirectQuery` + `Deneb` + `SVG`:** Primary deliverable; Git-friendly text formats + Microsoft-certified Vega-Lite custom visuals.
- **`@microsoft/powerbi-modeling-mcp`:** Official `stdio` MCP server for Antigravity-assisted TMDL/DAX authoring.

## 2. System Architecture & Data Pipeline
```text
[CISA KEV (6h)] ─┐
[URLhaus (5m)]   ─┼─▶ [Python Collectors (httpx + pydantic)] ─▶ [Normalizer & Defanger]
[ThreatFox (15m)]┘                                                      │
                                                                        ▼
[GeoLite2 .mmdb (optional)] ────────────────────────────────▶ [PostgreSQL 18 Star Schema]
                                                                        │ (DirectQuery + APR)
                                                                        ▼
                                                             [Power BI Desktop (.pbip)]
                                                       (PBIR Pages + TMDL + Deneb + SVG)
```

## 3. Database Schema & Power BI Semantic Model
- **Dimensions:** `dim_date`, `dim_source`, `dim_indicator`, `dim_malware_family`, `dim_geo_asn`, `dim_exploited_vulnerability` (CVEs kept strictly separate from IOCs).
- **Facts / Audit:** `fact_indicator_observation`, `fact_indicator_status_snapshot`, `etl_collection_run`, `stg_source_indicator_record`.
- **Live Refresh Strategy:** `APScheduler` writes to PostgreSQL every 5–15 min; Power BI uses **DirectQuery** + **Automatic Page Refresh** (Change Detection polling `MAX(finished_at_utc)` or 60s Fixed Interval).

## 4. Dashboard Page Structure & Design System
- **Concept 1 (Enterprise Intelligence Command Centre):**
  1. Executive SOC Overview
  2. Live IOC & Malware Stream
  3. CISA KEV Vulnerability Exposure
  4. Hosting Infrastructure Geo-Distribution
  5. Indicator Drill-Through & Feed Freshness Audit

## 5. Security, Reliability & Alternatives for Blocked Components
- **Security:** Secrets in `.env` (gitignored); IOCs defanged (`hxxp://`, `[.]`); no malware downloads; `.pbi/cache.abf` & `localSettings.json` excluded in `.gitignore`.
- **Blocked Component Fallback:** Until Power BI Desktop is installed, Phase 02 (PostgreSQL schema + Python ETL + unit tests) can proceed independently once DB credentials and `ABUSECH_AUTH_KEY` are provided.
