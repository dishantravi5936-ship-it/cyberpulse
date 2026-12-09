# CyberPulse — Engineering Learning Log

This log documents the architecture, implementation decisions, technologies, code explanations, errors, and solutions encountered throughout the **CyberPulse — Live Cyber Threat Intelligence and Analysis Dashboard Using Power BI and DAX** project.

---

## Phase 00: Environment Audit and Technical Readiness
**Date:** 2026-12-08

### Objectives
- Verify local Windows 11 development readiness without modifying unrelated projects, installing unapproved software, or consuming paid API credits.
- Establish a factual baseline in [`ENVIRONMENT_AUDIT.md`](./ENVIRONMENT_AUDIT.md).

### Key Findings & Architectural Implications
1. **Python & Isolation Ready:** Python 3.14.3, `pip 26.2.1`, and `venv` are operational. All CyberPulse Python dependencies should be isolated in `D:\cyberpulse\.venv` to avoid polluting global site-packages and to keep `C:\` free of package caches.
2. **Storage Constraint (`C:\` vs `D:\`):** `C:\` only has `4.02 GB` free while `D:\` has `73.11 GB` free. All project files, virtual environments, and threat-intelligence datasets must live on `D:\cyberpulse`, and `C:\` should be cleared before installing Power BI Desktop.
3. **Database Layer:** PostgreSQL 18 (`18.3-3`) is already installed and running on `localhost:5432`, whereas Microsoft SQL Server is not installed. Using PostgreSQL 18 as the CyberPulse analytical/staging store avoids unnecessary installs, provided we create a dedicated `cyberpulse` database and role.
4. **Power BI & PBIP Tooling:** Power BI Desktop, DAX Studio, and Tabular Editor are currently missing. Installing Power BI Desktop (and enabling `.pbip` + TMDL format) is a prerequisite before Phase 01+ dashboard development.
5. **Threat-Intel API Connectivity:** Direct HTTPS reachability was confirmed for NIST NVD, CISA KEV, MITRE ATT&CK, AbuseIPDB, VirusTotal, AlienVault OTX, abuse.ch (URLhaus & MalwareBazaar), GreyNoise, and Shodan.

### Errors / Issues Observed & Resolutions
- **Non-interactive `psql` failed (`fe_sendauth: no password supplied`):** Expected because no `pgpass.conf` or `PGPASSWORD` env var is configured. Resolved for audit purposes by using `pg_isready` to verify port `5432` readiness without prompting; actual role/database provisioning is deferred to setup.
- **Docker daemon unavailable (`dockerDesktopLinuxEngine` pipe not found):** Docker Desktop is not running. Not a blocker if CyberPulse runs natively on local Python + PostgreSQL 18.

---
*(Subsequent phases will append architecture decisions, schemas, DAX patterns, and troubleshooting notes below.)*
