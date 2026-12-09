# CyberPulse — Phase 01: Gap Analysis

What existing repositories cover vs. what must be built or remediated.

| Area | Covered by Verified Existing Tools | Gaps / Missing Functionality |
| :--- | :--- | :--- |
| **Feed Fetching** | `httpx`, `URLhaus`/`ThreatFox` `Auth-Key` patterns, CISA KEV public JSON | Need unified async/retry collectors with `Auth-Key` support, Pydantic validation, and rate-limit guards (`aegistrace` `csv_recent` is broken: `410 Gone`). |
| **Normalization & Dedup** | `urllib.parse`, `aegistrace` timestamp helpers | `aegistrace` `DOMAIN_RE` produces false positives on `.exe` filenames; need canonical `(ioc_type, normalized_value)` + defanging (`hxxp://`, `[.]`). |
| **Database Layer** | PostgreSQL `18.3-3` + `psycopg 3.3.10` | Need dedicated `cyberpulse` DB/role, idempotent `ON CONFLICT` upserts, star-schema views, and indexes (`aegistrace` SQLite is append-only). |
| **Scheduling & Freshness** | `APScheduler 3.11.3` | Need `etl_collection_run` audit table + freshness lag views. |
| **Power BI Authoring** | `PowerBI-ThemeTemplates`, `Deneb-Vega-Templates`, `powerbi-modeling-mcp` | **Power BI Desktop is missing**; need `C:` space cleanup, installation, `.pbip` initialization, DirectQuery setup, and custom DAX/PBIR pages. |
