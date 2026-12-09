# CyberPulse — Phase 01: Reusable Components Inventory

Integration Strategies: **A** Install package directly | **B** Integrate module with minimal edits | **C** Extract functions/classes | **D** Adapt report/theme/spec | **E** Architectural reference only | **F** Custom build.

| Capability | Selected Source | Source Files / Package | Strategy | Test Result | Dependencies | Required Modifications | License | Effort | Alternative | Blockers |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| HTTP Client & Validation | PyPI (`httpx`, `pydantic`) | `httpx 0.29.0`, `pydantic 2.14.4` | **A** | **PASS** | Python 3.14 | None | `BSD-3` / `MIT` | Low | `requests` | None |
| PostgreSQL Driver | PyPI (`psycopg[binary]`) | `psycopg 3.3.10` | **A** | **PARTIAL** | PostgreSQL 18 | None | `LGPL-3.0` | Low | `psycopg2` | DB credentials |
| Job Scheduling | PyPI (`APScheduler`) | `APScheduler 3.11.3` | **A** | **PASS** | Python 3.14 | None | `MIT` | Low | Windows Task Scheduler | None |
| IP Geolocation | `maxmind/GeoIP2-python` | `geoip2 5.4.0` | **A** | **PASS** (import) | `maxminddb`, GeoLite2 `.mmdb` | Add free `.mmdb` path config | `Apache-2.0` | Low | Skip GeoIP / ASN-only | Free MaxMind account |
| IOC Extraction / Parsing | `aegistrace-threat-intelligence` | `aegistrace/ioc_extractor.py`, `collectors.py` (`_parse_iso`, `_parse_datetime`) | **C** | **PARTIAL** | Python stdlib | Fix `DOMAIN_RE` filename false-positive; drop `csv_recent` | `MIT` | Low | Custom `urlparse` normalizer | None |
| abuse.ch API Patterns | `abusech/URLhaus`, `abusech/ThreatFox` | `reusable/collectors/*.py` | **E / C** | **PARTIAL** | `httpx` | Wrap with `Auth-Key`, retries, Pydantic models | `None` (reference) | Low | Custom client | Free `Auth-Key` |
| Power BI Theme Base | `MattRudy/PowerBI-ThemeTemplates` | `reusable/themes/GlobalLevelTemplate.json`, `theme-schema.json` | **D** | **NOT TESTED** | Power BI Desktop | Apply CyberPulse dark SOC palette & typography | `Unlicense` | Low | Build JSON from scratch | Power BI Desktop |
| Custom Charts (Deneb) | `avatorl/Deneb-Vega-Templates` | `reusable/deneb/*.deneb-template.json` | **D** | **NOT TESTED** | Deneb AppSource visual | Adapt to dark SOC palette & CyberPulse fields | `MIT` | Medium | Native Power BI charts | Power BI Desktop |
| Semantic Model Automation | `microsoft/powerbi-modeling-mcp` | `@microsoft/powerbi-modeling-mcp` (`npx`) | **A** | **NOT TESTED** | Node.js `v24.15.0`, PBIP | Configure `stdio` MCP + `--accepteula` | `MIT` | Medium | Manual TMDL edits | Power BI Desktop + `.pbip` |
| SOC Layout Reference | `RahulprakashPagar`, `Shashwath-K` | `Screenshots/*.png`, `Dashboard.pbix` | **E** | **NOT TESTED** | N/A | Layout inspiration only (especially `Shashwath-K` = no license) | `MIT` / `None` | N/A | Original wireframes | None |
| Relational Schema & Upserts | Custom (`CyberPulse`) | `sql/schema.sql`, `src/db/` | **F** | **NOT TESTED** | `psycopg`, PostgreSQL 18 | Build idempotent upserts & star schema views | Project | Medium | None | DB credentials |
