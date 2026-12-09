# CyberPulse — Phase 01: Implementation Roadmap

## Prerequisites (Manual User Actions Before Phase 02)
1. Free `10–15 GB` on `C:\` (currently `4.02 GB` free).
2. Install **Power BI Desktop (64-bit)** and verify launch.
3. Provide/configure authorized PostgreSQL 18 credentials for creating the `cyberpulse` DB & role.
4. Register free `ABUSECH_AUTH_KEY` at `https://auth.abuse.ch/` (and optional free MaxMind GeoLite2 `.mmdb`).

## Phased Delivery Sequence
- **Phase 02 — Database & Ingestion Core:** Create `cyberpulse` PostgreSQL schema, `httpx`/`pydantic` collectors (CISA KEV, URLhaus, ThreatFox), safe normalizer/defanger, `APScheduler` runner, and `pytest` suite.
- **Phase 03 — Semantic Model & DirectQuery:** Initialize `CyberPulse.pbip` in Power BI Desktop, connect DirectQuery to PostgreSQL, build star schema & DAX measures (with `powerbi-modeling-mcp` + `TMDL`).
- **Phase 04 — Dashboard UI & Deneb Visuals:** Apply dark SOC `Theme.json`, build 5 PBIR pages, Deneb Vega-Lite charts, SVG KPI cards, and Automatic Page Refresh.
- **Phase 05 — QA, Performance & Academic Polish:** Verify DirectQuery folding, APR latency, analytical guardrails, and final documentation.
