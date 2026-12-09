# CyberPulse — Phase 02: Integration Inventory

Distinguishes **Acquired**, **Tested**, **Integrated**, and **Reference-Only** components.

| Component / Source | Upstream Repo / Package | Commit / Version | License | Status | Where Integrated / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `httpx` | PyPI (`httpx`) | `0.29.0` | `BSD-3-Clause` | **Integrated & Tested** | `src/cyberpulse/collectors/base.py`, `cisa_kev.py`, `urlhaus.py`, `threatfox.py` |
| `pydantic` | PyPI (`pydantic`) | `2.14.4` | `MIT` | **Integrated & Tested** | `src/cyberpulse/models.py` |
| `psycopg` + `psycopg-binary` | PyPI (`psycopg`) | `3.3.10` | `LGPL-3.0` | **Integrated (DB Auth Pending)** | `src/cyberpulse/db/connection.py`, `migrations.py`, `repository.py` |
| `APScheduler` | PyPI (`APScheduler`) | `3.11.3` | `MIT` | **Integrated & Tested** | `src/cyberpulse/scheduler.py` |
| `geoip2` + `maxminddb` | `maxmind/GeoIP2-python` | `5.4.0` / `3.3.0` | `Apache-2.0` | **Integrated & Tested (Optional)** | `src/cyberpulse/enrichment/geoip.py` (degrades gracefully without `.mmdb`) |
| `python-dotenv` | PyPI (`python-dotenv`) | `1.2.4` | `BSD-3-Clause` | **Integrated & Tested** | `src/cyberpulse/config.py` |
| `AegisTrace` timestamp helpers | `frangelbarrera/aegistrace-threat-intelligence` | `f9640f9` | `MIT` | **Integrated (Adapted)** | `src/cyberpulse/normalizer.py` (`parse_utc_datetime`, `parse_iso_utc`); `DOMAIN_RE` bug fixed; deprecated `csv_recent` dropped |
| `PowerBI-ThemeTemplates` | `MattRudy/PowerBI-ThemeTemplates` | `6f4ffcf` | `Unlicense` | **Acquired (Not Yet Applied)** | `reusable/themes/` — awaiting Power BI Desktop |
| `Deneb-Vega-Templates` | `avatorl/Deneb-Vega-Templates` | `2f4a29c` | `MIT` | **Acquired (Not Yet Applied)** | `reusable/deneb/` — awaiting Power BI Desktop |
| `powerbi-modeling-mcp` | `microsoft/powerbi-modeling-mcp` | `9540a16` | `MIT` | **Acquired (Blocked)** | `upstream/powerbi-modeling-mcp/` — awaiting Power BI Desktop & `.pbip` |
| `RahulprakashPagar` `.pbix` | `RahulprakashPagar/Cybersecurity-Threat-Analysis-dashboard-using-PowerBi` | `6f98d67` | `MIT` | **Reference-Only** | Inspected ZIP/Layout (`11` pages, standard visuals); no PBIP/TMDL/Deneb |
| `URLhaus` / `ThreatFox` snippets | `abusech/URLhaus`, `abusech/ThreatFox` | `7f63abe`, `f056d95` | `None` | **Reference-Only (Removed from `reusable/`)** | Unlicensed snippets removed from `reusable/collectors/`; collectors built independently from official API docs |
