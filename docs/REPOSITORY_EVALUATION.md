# CyberPulse — Phase 00: Repository Validation

All 8 repositories were inspected read-only via the GitHub REST API (`https://api.github.com/repos/{owner}/{repo}`) on `2026-12-08`. No repositories were cloned or executed.

---

## Validation Matrix

| Repository | Exists | License | Primary Language | Archived | Last Pushed | Stars | Compatibility & Reuse Assessment |
| :--- | :---: | :--- | :--- | :---: | :--- | :---: | :--- |
| `abusech/URLhaus` | Yes | None specified | Python | No | `2024-11-09` | 77 | **PASS (Reference):** Official platform repo. Use official API/CSV endpoints rather than cloning server code. |
| `abusech/ThreatFox` | Yes | None specified | Python | No | `2026-01-01` | 71 | **PASS (Reference):** Official IOC sharing platform repo. Use official v1 API endpoints. |
| `cisagov/kev-data` | Yes | `NOASSERTION` (US Gov Public Domain) | HTML | No | `2026-12-08` | 153 | **PASS (Data Source):** Official daily mirror of CISA KEV JSON/CSV files. Directly usable. |
| `frangelbarrera/aegistrace-threat-intelligence` | Yes | `MIT` | Python | No | `2026-10-02` | 9 | **PASS (Reference Only):** Python CTI pipeline (Plotly + CSV). Useful for architectural comparison; CyberPulse uses PostgreSQL + Power BI instead. |
| `maxmind/GeoIP2-python` | Yes | `Apache-2.0` | Python | No | `2026-12-07` | 1,225 | **PASS (Reusable Library):** Official Python `geoip2` library. Requires free MaxMind GeoLite2 account & `.mmdb` download (EULA). |
| `microsoft/powerbi-modeling-mcp` | Yes | `MIT` | Node/Binary | No | `2026-12-07` | 1,323 | **PASS (Tooling):** Official Power BI Modeling MCP server (`stdio`). Compatible with PBIP/TMDL and running Power BI Desktop once installed. |
| `data-goblin/power-bi-agentic-development` | Yes | `GPL-3.0` | C# / Skills | No | `2026-11-25` | 1,126 | **PARTIAL (Reference Only):** Rich Power BI/TMDL agent skills. `GPL-3.0` copyleft applies to copied code; use as conceptual reference only. |
| `pawelkulakowski/is-pbip-safe` | Yes | None specified | PBIP | No | `2026-11-18` | 1 | **PASS (Security Reference):** Demonstrates that PBIP folders can cache data/queries/clicks (`cache.abf`, `localSettings.json`). Directly informs `.gitignore`. |
