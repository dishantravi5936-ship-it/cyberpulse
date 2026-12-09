# CyberPulse — Phase 01: End-to-End Connectivity Proof of Concept

```text
Public API (CISA KEV) ──[PASS: 1,815 CVEs, 1,346 ms]──▶ Python Normalize/Dedup (PASS: 1,815 unique CVEs)
                                                                │
                                                  [PARTIAL: psycopg reached 5432 in 538 ms; auth needed]
                                                                ▼
                                                        PostgreSQL 18.3-3 (Running on localhost:5432)
                                                                │
                                                  [BLOCKED: Power BI Desktop not installed]
                                                                ▼
                                                Power BI DirectQuery + APR Visual
```

## Stage-by-Stage Verification

| Stage | Result | Evidence | Remaining Dependency |
| :--- | :--- | :--- | :--- |
| 1. Public Threat Feed Fetch (CISA KEV) | **PASS** | `httpx.get(...)` → `HTTP 200`, `1,815` records in `1,346.4 ms` | None for CISA KEV; `ABUSECH_AUTH_KEY` needed for URLhaus/ThreatFox |
| 2. Python Normalization & Deduplication | **PASS** | Deduplicated `1,815` unique `cveID`s in `sandbox/.venv` | Fix `AegisTrace` `DOMAIN_RE` false positive before URL/domain extraction |
| 3. PostgreSQL Driver & Server Handshake | **PARTIAL** | `psycopg 3.3.10` reached `127.0.0.1:5432` & `::1:5432` in `538.3 ms` | Authorized DB credentials to create `cyberpulse` DB & run `SELECT 1` |
| 4. Power BI DirectQuery Connection | **BLOCKED** | Not tested | Install Power BI Desktop (64-bit) after freeing `C:` space |
| 5. Automatic Page Refresh (APR) Visual | **BLOCKED** | Not tested | Power BI Desktop + DirectQuery model |

## Database Evaluation: PostgreSQL 18 vs. SQL Server
- **Selected: PostgreSQL 18.3-3.** Already installed and running (`postgresql-x64-18`), zero cost, native Power BI DirectQuery support, `psycopg 3.3.10` verified in Python 3.14, and supports `TEXT[]`, `TIMESTAMPTZ`, and `ON CONFLICT` idempotent upserts cleanly. SQL Server is not installed and would consume scarce `C:\` disk space.
