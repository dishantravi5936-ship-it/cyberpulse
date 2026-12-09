# CyberPulse — Phase 00: Environment Audit & Technical Readiness

**Audit Date:** 2026-12-08  
**Workspace:** `D:\cyberpulse` (currently empty prior to Phase 00)  
**Host OS:** Microsoft Windows 11 Home Single Language (`10.0.26200`, Build `26200`, 64-bit)  
**Scope:** Non-destructive, read-only inspection of development tools, databases, Power BI Desktop, PBIP/semantic model tooling, system resources, and cybersecurity API connectivity. No software was installed, no paid API credits were consumed, and no credentials were exposed.

---

## Executive Summary

| Metric | Result |
| :--- | :--- |
| **Overall Readiness Status** | **NOT READY (Blocked on Power BI Desktop & `C:` Disk Space)** |
| **Core Python / Git / IDE Stack** | **Ready** (Python 3.14.3, pip 26.2.1, venv, Git 2.52.0, VS Code 1.149.0) |
| **Local Database Engine** | **Partially Ready** (PostgreSQL 18.3-3 running on `localhost:5432`; needs authorized credentials/role setup) |
| **Power BI & Semantic Tooling** | **Blocked** (Power BI Desktop, DAX Studio, Tabular Editor, and PBIP/TMDL extensions are missing) |
| **External Threat Feed Connectivity** | **Ready** (All 10 tested official cybersecurity API domains reachable via HTTPS) |
| **System Resources** | **Warning** (`C:\` has only `4.02 GB` free; RAM `1.61 GB` free of `15.23 GB` at audit time; `D:\` has `73.11 GB` free) |

---

## Detailed Component Audit

### 1. Python Installation and Version
- **Status:** Installed
- **Version:** `Python 3.14.3` (64-bit, default on PATH via `C:\Python314\python.exe` and `py -V:3.14 *`). Additional versions present: Python 3.10.11, Python 3.11.9, Python 3.14.2, Miniconda3 (`py313_25.11.1-1`), Miniforge3 (`26.3.2-3`).
- **Working:** Yes
- **Essential or Optional:** Essential (for threat-intel ingestion scripts, ETL, and API polling)
- **Evidence:**
  - `python --version` → `Python 3.14.3`
  - `where.exe python` → `C:\Python314\python.exe` (first on PATH)
  - `py --list` → `-V:3.14 *        Python 3.14 (64-bit)`
- **Recommended Corrective Action:** None required. Note that Python 3.14 is very recent; if any third-party data/PostgreSQL wheel lacks prebuilt Python 3.14 binaries, Python 3.11.9 (`py -3.11`) is already available as a fallback.

### 2. pip and Virtual Environment Support
- **Status:** Installed
- **Version:** `pip 26.2.1` (Python 3.14)
- **Working:** Yes
- **Essential or Optional:** Essential
- **Evidence:**
  - `pip --version` → `pip 26.2.1 from C:\Users\Admin\AppData\Roaming\Python\Python314\site-packages\pip (python 3.14)`
  - `python -c "import venv, ensurepip, sqlite3, ssl; print('venv/ensurepip/sqlite3/ssl OK')"` → `venv/ensurepip/sqlite3/ssl OK`
  - `python -m venv <scratch>\test_venv` → `venv created OK` (temporary test environment deleted immediately after verification)
- **Recommended Corrective Action:** None required. Create the project `.venv` inside `D:\cyberpulse\.venv` (on `D:\` where `73.11 GB` is free) when implementation begins.

### 3. Git Installation
- **Status:** Installed
- **Version:** `git version 2.52.0.windows.1` (`C:\Program Files\Git\`)
- **Working:** Yes
- **Essential or Optional:** Essential
- **Evidence:**
  - `git --version` → `git version 2.52.0.windows.1`
- **Recommended Corrective Action:** None required.

### 4. VS Code Availability
- **Status:** Installed
- **Version:** `1.149.0` (`fd90a6deb021003d28f232fd2199a70348aa3d28`, x64, User Installer)
- **Working:** Yes (18 extensions installed, including `ms-python.python`, `ms-python.vscode-pylance`, `ms-python.debugpy`, `ms-python.vscode-python-envs`, `oracle.sql-developer`)
- **Essential or Optional:** Optional (recommended IDE)
- **Evidence:**
  - `code --version` → `1.149.0`
  - `code --list-extensions` → 18 extensions returned
- **Recommended Corrective Action:** Optionally install a PostgreSQL extension and TMDL/DAX syntax extensions in VS Code when setting up PBIP/database workflows.

### 5. Power BI Desktop Installation and Version
- **Status:** **Missing**
- **Version:** N/A
- **Working:** Not working (not installed)
- **Essential or Optional:** **Essential** (core project deliverable)
- **Evidence:**
  - `Get-AppxPackage *PowerBI*` → No packages returned
  - Uninstall registry scan (`HKLM` / `WOW6432Node` / `HKCU`) → No Power BI entries
  - Checked standard executable paths:
    - `C:\Program Files\Microsoft Power BI Desktop\bin\PBIDesktop.exe` → `False`
    - `C:\Program Files (x86)\Microsoft Power BI Desktop\bin\PBIDesktop.exe` → `False`
    - `C:\Users\Admin\AppData\Local\Microsoft\WindowsApps\PBIDesktopStore.exe` → `False`
- **Recommended Corrective Action:** Free disk space on `C:\` first (currently only `4.02 GB` free), then install **Microsoft Power BI Desktop (64-bit)** via Microsoft Store or the official Microsoft Download Center installer.

### 6. PostgreSQL Installation and Service Status
- **Status:** Installed
- **Version:** `PostgreSQL 18` (`18.3-3`, `C:\Program Files\PostgreSQL\18`)
- **Working:** Service is running and accepting TCP connections on `localhost:5432`
- **Essential or Optional:** Optional (Recommended local analytical/staging database for CyberPulse)
- **Evidence:**
  - Registry: `PostgreSQL 18 | 18.3-3 | C:\Program Files\PostgreSQL\18`
  - `Get-Service *postgres*` → `postgresql-x64-18` (`Running`, `Automatic`)
  - `C:\Program Files\PostgreSQL\18\bin\pg_isready.exe -h localhost -p 5432` → `localhost:5432 - accepting connections`
  - `Get-Command psql` → Not on system `PATH`
- **Recommended Corrective Action:** Add `C:\Program Files\PostgreSQL\18\bin` to `PATH` (optional convenience) and configure a dedicated `cyberpulse` database and role in a future setup phase.

### 7. Microsoft SQL Server Installation and Service Status
- **Status:** **Missing**
- **Version:** N/A
- **Working:** Not working (not installed)
- **Essential or Optional:** Optional (PostgreSQL 18 is already available as the relational backend)
- **Evidence:**
  - `Get-Service *sql*, *mssql*` → No SQL Server services found
  - `Test-Path "C:\Program Files\Microsoft SQL Server"` → `False`
  - `Get-Command sqlcmd, sqllocaldb` → Not found
- **Recommended Corrective Action:** None required if PostgreSQL 18 is used as the CyberPulse data store. Install SQL Server Express / Developer only if a T-SQL / SQL Server-specific requirement is introduced.

### 8. Docker CLI and Docker Daemon Status
- **Status:** CLI Installed / Daemon Not Running
- **Version:** `Docker version 29.9.3, build 5457199`
- **Working:** **Not working** (Docker daemon pipe is unavailable)
- **Essential or Optional:** Optional (not required if running local Python + local PostgreSQL 18)
- **Evidence:**
  - `docker --version` → `Docker version 29.9.3, build 5457199`
  - `docker info --format '{{.ServerVersion}}'` → `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.`
- **Recommended Corrective Action:** Start Docker Desktop only if containerization is needed later. Note that `C:\` only has `4.02 GB` free, which is insufficient for large container images unless Docker data root is moved to `D:\` or `E:\`.

### 9. Available Disk Space and System Resources
- **Status:** Installed / Available (with **Critical Low Disk Space on `C:\`** and **Low Free RAM**)
- **Version / Specs:**
  - OS: Microsoft Windows 11 Home Single Language (`10.0.26200`, Build `26200`, 64-bit)
  - CPU: `AMD Ryzen 7 7445HS w/ Radeon 740M Graphics`
  - RAM: `15.23 GB` Total, `1.61 GB` Free at audit time
  - Drives:
    - `C:\`: `195.98 GB` Used / **`4.02 GB` Free**
    - `D:\`: `64.83 GB` Used / `73.11 GB` Free
    - `E:\`: `71.86 GB` Used / `66.09 GB` Free
- **Working:** Yes, but `C:\` free space is critically low
- **Essential or Optional:** Essential
- **Evidence:** `Get-PSDrive -PSProvider FileSystem` and `Get-CimInstance Win32_OperatingSystem / Win32_Processor`
- **Recommended Corrective Action:**
  1. Free at least `10–15 GB` on `C:\` before installing Power BI Desktop (Power BI Desktop + user cache + Windows pagefile + temp files require breathing room on `C:\`).
  2. Keep all CyberPulse code, `.venv`, raw threat-intel datasets, and `.pbip`/`.pbix` files on `D:\cyberpulse` (`73.11 GB` free).
  3. Close heavy background applications before running Power BI Desktop alongside Python ETL/PostgreSQL to relieve the `1.61 GB` free RAM pressure.

### 10. Network Connectivity to Official Cybersecurity API Domains
- **Status:** Available
- **Version:** HTTPS / TLS 1.2+
- **Working:** Yes — all 10 tested official cybersecurity domains responded over HTTPS (no paid API credits consumed)
- **Essential or Optional:** Essential
- **Evidence (`Invoke-WebRequest -Method Head -TimeoutSec 8`):**
  - `services.nvd.nist.gov` (NIST NVD v2) → `HTTP 200 (OK)`
  - `www.cisa.gov` (CISA KEV JSON feed) → `HTTP 200 (OK)`
  - `attack.mitre.org` (MITRE ATT&CK) → `HTTP 200 (OK)`
  - `api.abuseipdb.com` (AbuseIPDB) → `HTTP 405 (Reachable - Auth/Method response)`
  - `www.virustotal.com` (VirusTotal v3) → `HTTP 401 (Reachable - Auth/Method response)`
  - `otx.alienvault.com` (AlienVault OTX) → `HTTP 403 (Reachable - Auth/Method response)`
  - `urlhaus-api.abuse.ch` (abuse.ch URLhaus) → `HTTP 401 (Reachable - Auth/Method response)`
  - `mb-api.abuse.ch` (abuse.ch MalwareBazaar) → `HTTP 401 (Reachable - Auth/Method response)`
  - `api.greynoise.io` (GreyNoise) → `HTTP 404 (Reachable - Auth/Method response)`
  - `api.shodan.io` (Shodan) → `HTTP 404 (Reachable - Auth/Method response)`
- **Recommended Corrective Action:** None for network reachability. Free-tier API keys will be needed in later phases for authenticated feeds (NVD optional key for higher rate limits, AbuseIPDB, VirusTotal, OTX, etc.), stored securely in `.env` (gitignored).

### 11. Power BI Development Utilities, PBIP Support, and Semantic Model Tooling
- **Status:** **Missing**
- **Version:** N/A
- **Working:** Not working (not installed)
- **Essential or Optional:** Optional for basic `.pbix`; **Recommended/Essential** for Git-versioned `.pbip` + TMDL semantic model development and DAX performance profiling
- **Evidence:**
  - `DaxStudio.exe` → `False`
  - `TabularEditor.exe` / `TabularEditor3.exe` → `False`
  - `pbi-tools` → Not found via `Get-Command`
  - `code --list-extensions` → No Power BI, DAX, PBIP, or TMDL extensions installed
  - Power BI Desktop (required to save `.pbip` / TMDL projects) → Not installed
- **Recommended Corrective Action:** After installing Power BI Desktop, enable **Power BI Project (.pbip) save option** and **TMDL format** in Power BI Desktop Preview Features. Optionally install **DAX Studio** and **Tabular Editor 2** (free/open-source) for DAX query profiling and semantic model automation.

### 12. Power BI Desktop Launch Verification
- **Status:** **Not Tested / Blocked**
- **Version:** N/A
- **Working:** Not working (cannot launch because Power BI Desktop is not installed)
- **Essential or Optional:** Essential
- **Evidence:** No `PBIDesktop.exe` or `PBIDesktopStore.exe` binary exists on the system.
- **Recommended Corrective Action:** Re-verify launch after Power BI Desktop is installed.

### 13. Local Database Connection Verification (Authorized Configurations)
- **Status:** **Partially Working (Server Reachable, No Pre-Authorized Credentials)**
- **Version:** PostgreSQL 18.3-3 (`localhost:5432`)
- **Working:** Server accepts TCP connections (`pg_isready` succeeded), but non-interactive `psql -w` connection failed due to missing authorized credentials. SQL Server is not installed.
- **Essential or Optional:** Optional (or Essential if PostgreSQL is selected as the primary warehouse)
- **Evidence:**
  - `pg_isready.exe -h localhost -p 5432` → `localhost:5432 - accepting connections`
  - `%APPDATA%\postgresql\pgpass.conf` → `False`
  - Environment variables `PGUSER`, `PGHOST`, `PGPASSWORD` → All unset (`False`)
  - `psql.exe -h localhost -p 5432 -w -c "SELECT version();"` → `psql: error: connection to server at "localhost" (::1), port 5432 failed: fe_sendauth: no password supplied`
  - `psql.exe -h localhost -p 5432 -U postgres -w -c "SELECT version();"` → `fe_sendauth: no password supplied`
- **Recommended Corrective Action:** When ready for database setup, authenticate with your authorized PostgreSQL superuser password to create a dedicated `cyberpulse` database and least-privilege role, and store connection settings in a gitignored `.env` file.

---

## Summary of Blockers & Recommended Next Actions

### Blockers
1. **Power BI Desktop is not installed** — Blocks `.pbix`/`.pbip` authoring, DAX model building, and launch verification.
2. **Critically low disk space on `C:\` (`4.02 GB` free)** — Risks installation failure or system instability when installing Power BI Desktop and running Windows/Power BI caches.

### Recommended Next Actions (Before Phase 01)
1. **Free space on `C:\`** (target at least `10–15 GB` free).
2. **Install Power BI Desktop (64-bit)** and verify it launches cleanly.
3. **(Recommended)** Install **DAX Studio** and **Tabular Editor 2**, and enable **PBIP / TMDL** preview features in Power BI Desktop.
4. **Confirm PostgreSQL 18 credentials** (or decide whether Phase 01 will use PostgreSQL 18 or local Parquet/SQLite/DuckDB staging).
