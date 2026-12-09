# CyberPulse — Phase 01: Functional Test Results

All tests were executed in `D:\cyberpulse\sandbox\.venv` (`Python 3.14.3`) on `2026-12-09`.

| # | Test | Result | Evidence / Sanitized Output | Blockers / Notes |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Sandbox `.venv` & Package Install | **PASS** | Installed `psycopg 3.3.10`, `psycopg-binary 3.3.10`, `APScheduler 3.11.3`, `geoip2 5.4.0`, `httpx 0.29.0`, `pydantic 2.14.4` | None |
| 2 | `AegisTrace` `ioc_extractor.extract_iocs()` | **PARTIAL** | Extracted `192.0.2.10` (`ip`) and `example.invalid` (`domain`), **but falsely classified `bad.exe` as `domain`** | Regex bug on URL file extensions |
| 3 | `AegisTrace` `fetch_urlhaus()` target URL | **FAIL** | `HEAD https://urlhaus.abuse.ch/downloads/csv_recent/` → `HTTP 410 Gone` | Upstream URL deprecated; must use `urlhaus-api.abuse.ch` + `Auth-Key` |
| 4 | CISA KEV Live API Fetch & Dedup | **PASS** | `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` → `HTTP 200`, `1,815` records, `1,815` unique CVEs, `1,346.4 ms` | None |
| 5 | URLhaus & ThreatFox API Reachability | **PARTIAL** | `HEAD` → `HTTP 401` on both `urlhaus-api.abuse.ch/v1/urls/recent/limit/1/` and `threatfox-api.abuse.ch/api/v1/` | Free `Auth-Key` from `auth.abuse.ch` required for `200 OK` |
| 6 | PostgreSQL `psycopg` Connection | **PARTIAL** | `psycopg.connect(...)` reached `127.0.0.1:5432` and `::1:5432` in `538.3 ms` → `OperationalError: fe_sendauth: no password supplied` | Authorized DB credentials needed |
| 7 | `APScheduler` Dry-Run Registration | **PASS** | `BackgroundScheduler.add_job(..., 'interval', minutes=5)` → `poc_job interval[0:05:00]` | None |
| 8 | `geoip2` Import & Initialization | **PASS** | `geoip2 5.4.0` + `maxminddb 3.3.0` imported cleanly | Requires free GeoLite2 `.mmdb` file for IP lookup test |
| 9 | Power BI PBIX/PBIP Open & Render | **BLOCKED** | Not tested | Power BI Desktop not installed |
| 10 | Power BI Modeling MCP (`stdio`) | **NOT TESTED** | Node `v24.15.0` & `npm 11.12.1` ready | Requires Power BI Desktop / `.pbip` target |
