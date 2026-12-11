# CyberPulse — 5-Minute Classroom Demo & Viva Guide

## 5-Minute Classroom Demonstration Sequence
1. **0:00–0:45 | Problem Statement & Live Sources:** Explain how CyberPulse separates IOCs (URLhaus, ThreatFox) from exploited software CVEs (CISA KEV) using genuine APIs—no static Kaggle CSVs or fabricated severity scores.
2. **0:45–1:30 | PostgreSQL Schema & SQL Analytics:** Show `sql/004_v2_analytics.sql` / `sql/academic_queries.sql` (`ROW_NUMBER()` for latest URL status, 7-day moving average + z-score `INSUFFICIENT_DATA` guard, Pareto malware ranking).
3. **1:30–2:15 | FastAPI & Swagger (`/docs`):** Run `.\scripts\start-cyberpulse.ps1`, open `http://127.0.0.1:8050/docs`, and execute `GET /api/summary`, `GET /api/analytics/malware`, and `GET /api/threats` (showing defanged `hxxp://` URLs).
4. **2:15–4:15 | Power BI V2 Dashboard (`CyberPulse_Working.pbip`):**
   - **Page 1 (Live Command Centre):** Show 6 KPIs (`20,693` unique IOCs, `199` online URLs, `1,815` KEV CVEs), 7D Moving Avg Area Chart, Threat Category Donut, Malware Treemap, UTC Day×Hour Heatmap, and Live Feed Strip. Filter by `Threat Feed` or `Date` to demonstrate DirectQuery cross-filtering.
   - **Page 2 (Threat & Malware):** Show Pareto Combo Chart (`VShell` #1), Confidence×Volume Scatter, and Defanged Stream.
   - **Page 3 (Infrastructure):** Show honest `0.0%` GeoIP coverage (optional `.mmdb` unconfigured) and Indicator Type Treemap.
   - **Page 4 (Vulnerability Intelligence):** Show CISA KEV CVEs, Ransomware share (`20.0%`), and federal remediation windows.
   - **Page 5 (Live Feed & Data Health):** Show `3/3` healthy feeds, deduplication counts (`received` vs `inserted` vs `updated`), and Automatic Page Refresh (`120s`).
5. **4:15–5:00 | Live Sync & Docker Architecture:** Explain the three refresh tiers (API polling 5–15m → PostgreSQL → Power BI DirectQuery APR) and optional `docker-compose.yml` (`full-stack` profile on port `5434`).

---

## Viva Preparation Q&A

1. **Why PostgreSQL instead of static CSV?**  
   Static CSVs cannot support concurrent reads/writes, idempotent `ON CONFLICT` deduplication, window-function SQL views, least-privilege roles (`cyberpulse_ingest` vs `cyberpulse_reader`), or Power BI DirectQuery.
2. **Why DirectQuery instead of Import mode?**  
   DirectQuery queries PostgreSQL live on every slicer interaction and Automatic Page Refresh tick, ensuring the dashboard reflects new `APScheduler` collections without manual `.pbix` republishing.
3. **Why is FastAPI separate from Power BI?**  
   Power BI connects directly to PostgreSQL via DirectQuery for optimal SQL folding; FastAPI provides an independent read-only REST/JSON and Swagger interface for programmatic monitoring (`/health`, `/api/summary`, `/api/threats`).
4. **How are SQL joins used?**  
   `INNER JOIN` links staging source records to canonical indicators, sources, malware families, and types (`vw_live_ioc_overview`), while `LEFT JOIN` preserves records even when optional GeoIP (`dim_geo_asn`) or status snapshots are absent.
5. **How are duplicate indicators prevented?**  
   `dim_indicator` enforces `UNIQUE (indicator_type_id, normalized_value)` and `stg_source_indicator_record` enforces `UNIQUE (source_id, external_record_id)` with `ON CONFLICT DO UPDATE`. Repeated sightings are logged in `fact_indicator_observation` without inflating unique counts.
6. **How does DAX contribute to analytics?**  
   DAX computes filter-context-aware KPIs (`DISTINCTCOUNT` on `indicator_id`, latest `Online Malicious URLs`, `Rolling 7D Avg IOCs` via `DATESINPERIOD`, `% Ransomware KEVs`, and `Feed Health Summary`).
7. **How does live refresh work?**  
   Three distinct layers: (1) `APScheduler` polls URLhaus (`5m`), ThreatFox (`15m`), and CISA KEV (`6h`); (2) Python upserts into PostgreSQL; (3) Power BI DirectQuery + Automatic Page Refresh (`120s`) re-queries PostgreSQL.
8. **Why is Docker useful?**  
   `Dockerfile` and `docker-compose.yml` package the Python ETL, FastAPI, and an isolated PostgreSQL instance (`5434`) reproducibly across machines, while keeping native Windows PostgreSQL (`5433`) intact.
9. **What does CyberPulse detect—and NOT detect?**  
   It tracks **publicly reported** threat indicators and known exploited CVEs. It does **not** detect confirmed intrusions in a private network, nor does hosting IP geography represent attacker physical origin.
