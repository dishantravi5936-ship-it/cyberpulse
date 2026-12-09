# CyberPulse — Phase 01: Environment Audit

**Last Verified:** 2026-12-09  
**Workspace:** `D:\cyberpulse` (with `research/`, `upstream/`, `sandbox/`, `reusable/`, `design/`, `docs/`, `tests/`)  
**Host OS:** Microsoft Windows 11 Home Single Language (`10.0.26200`, Build `26200`, 64-bit)  
**CPU / RAM:** AMD Ryzen 7 7445HS w/ Radeon 740M Graphics | `15.23 GB` Total (`1.61 GB` Free at baseline audit)

---

## Verified Component Matrix

| Component | Status | Version / Spec | Result | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Python | Installed | `3.14.3` (64-bit) | **PASS** | `C:\Python314\python.exe`; `3.10.11`, `3.11.9` also present |
| Sandbox `.venv` | Created & Active | `D:\cyberpulse\sandbox\.venv` (`pip 25.3`) | **PASS** | `psycopg 3.3.10`, `APScheduler 3.11.3`, `geoip2 5.4.0`, `httpx 0.29.0`, `pydantic 2.14.4` installed cleanly |
| Git | Installed | `2.52.0.windows.1` | **PASS** | Shallow-cloned 9 repos into `upstream/` |
| Node.js & npm | Installed | Node `v24.15.0`, npm `11.12.1` | **PASS** | `C:\Program Files\nodejs\node.exe` |
| VS Code | Installed | `1.149.0` (x64) | **PASS** | 18 extensions installed (Python/Pylance/SQL Developer) |
| PostgreSQL | Running | `18.3-3` (`postgresql-x64-18`) | **PARTIAL** | `pg_isready` PASS (`localhost:5432`); `psycopg.connect()` reached server in `538.3 ms`, failed auth (`fe_sendauth: no password supplied`) |
| SQL Server | Missing | N/A | **FAIL** (Optional) | No SQL Server services or binaries installed |
| Power BI Desktop | Missing | N/A | **FAIL** (Blocker) | Not in Appx, Registry, `Program Files`, or `WindowsApps` |
| PBIP / PBIR / TMDL Tools | Missing | N/A | **FAIL** | Power BI Desktop, DAX Studio, Tabular Editor, `pbi-tools` missing |
| Docker (Optional) | CLI Only | `29.9.3` | **PARTIAL** | Daemon stopped (`dockerDesktopLinuxEngine` pipe not found) |
| Disk Space | Constrained on `C:` | `C:` `4.02 GB` free / `D:` `73.11 GB` free | **PARTIAL** | `C:` must be freed (`10–15 GB`) before installing Power BI Desktop |
