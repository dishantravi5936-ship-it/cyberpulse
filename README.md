# CyberPulse — Live Cyber Threat Intelligence & Analysis Dashboard

**Domain:** Third-Year CSE (Data Science) Academic Project  
**Primary Deliverable:** Microsoft Power BI Desktop (`PBIP` / `PBIR` / `TMDL` + `DirectQuery` + `DAX`) backed by **PostgreSQL 19**, **Python 3.14 ETL (`APScheduler`)**, and **FastAPI**.

---

## 1. Problem Statement & Objectives
Security analysts and students often rely on static CSV dumps that conflate software vulnerabilities (CVEs) with network/file indicators (IOCs), inflate counts on repeated polling, and lack freshness monitoring. **CyberPulse** solves this by:
1. Ingesting genuine public threat metadata from **CISA KEV**, **abuse.ch URLhaus**, and **abuse.ch ThreatFox**.
2. Enforcing strict dimensional separation (`dim_indicator` vs. `dim_exploited_vulnerability` vs. `fact_indicator_observation`).
3. Exposing live PostgreSQL analytical views via **Power BI DirectQuery** (with 25+ DAX measures and Automatic Page Refresh) and a read-only **FastAPI** REST/Swagger layer.

## 2. System Architecture & Database Relationships

```text
[CISA KEV (6h)] ──┐
[URLhaus (5m)]   ──┼─▶ [Python ETL (httpx + pydantic + APScheduler)] ─▶ [PostgreSQL 19 (:5433)]
[ThreatFox (15m)]┘                                                            │
                                          ┌───────────────────────────────────┴─────────────────────────┐
                                          ▼ (DirectQuery: cyberpulse_reader)                            ▼ (REST: cyberpulse_reader)
                              [Power BI Desktop (.pbip)]                                     [FastAPI (:8050) + /docs]
                        (5 Pages, Obsidian Theme, 25+ DAX Measures)
```

```text
dim_date (full_date) ◀──── vw_ioc_daily_trend (reported_date_utc)
                     ◀──── vw_kev_vulnerability_summary (date_added)
dim_indicator (indicator_id) ◀── stg_source_indicator_record ◀── fact_indicator_observation
                                                             ◀── fact_indicator_status_snapshot
```

## 3. Quick Start (Native Windows — Recommended)
1. **Start Background Scheduler + FastAPI (`:8050`):**
   ```powershell
   .\scripts\start-cyberpulse.ps1
   ```
2. **Check Health & Live Counts:**
   ```powershell
   .\scripts\check-health.ps1
   ```
   - Swagger UI: `http://127.0.0.1:8050/docs`
3. **Open Power BI Dashboard:**
   Open `D:\cyberpulse\powerbi\CyberPulse_Working.pbip` in Power BI Desktop (`D:\bin\PBIDesktop.exe`). Authenticate to PostgreSQL (`localhost:5433`, `cyberpulse`) using `cyberpulse_reader` from `.env`.
4. **Stop Services Cleanly:**
   ```powershell
   .\scripts\stop-cyberpulse.ps1
   ```

## 4. Optional Docker Deployment
- **API-only (connects to native PostgreSQL `5433`):** `docker compose up --build -d`
- **Full containerized stack (uses isolated PostgreSQL on port `5434`):** `docker compose --profile full-stack up --build -d`
- *(Note: Docker Desktop daemon is currently stopped on this host, so native Windows execution is the active verified mode.)*

## 5. Automated Testing
```powershell
d:\cyberpulse\sandbox\.venv\Scripts\pytest.exe -v d:\cyberpulse\tests
```
**Latest Verified Result:** `21 passed` (unit, mocked, live CISA KEV, real PostgreSQL integration, and live FastAPI endpoints).

## 6. Key Files
- [docs/VIVA_AND_DEMO_GUIDE.md](./docs/VIVA_AND_DEMO_GUIDE.md) — 5-minute demo script & viva Q&A
- [sql/002_schema.sql](./sql/002_schema.sql), [sql/003_views_and_indexes.sql](./sql/003_views_and_indexes.sql), [sql/004_v2_analytics.sql](./sql/004_v2_analytics.sql), [sql/academic_queries.sql](./sql/academic_queries.sql)
- [src/cyberpulse/api.py](./src/cyberpulse/api.py), [src/cyberpulse/scheduler.py](./src/cyberpulse/scheduler.py)
- [powerbi/CyberPulse_Working.pbip](./powerbi/CyberPulse_Working.pbip)
