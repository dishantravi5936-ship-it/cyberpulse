# CyberPulse — Phase 00: Real Data Source Validation

**Validation Date:** 2026-12-08  
**Safety Policy:** Metadata-only probes (`HEAD` / small `GET` for public unauthenticated JSON). No malware samples downloaded, no reported malicious URLs visited, no credentials invented or bypassed.

---

## 1. CISA Known Exploited Vulnerabilities (KEV)

- **Endpoint:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **Authentication:** None required.
- **Free Access Eligibility:** 100% free, public US Government data.
- **Rate Limits / Polling:** Updated daily (or as new exploited CVEs are added). Polling every 6–24 hours is sufficient and polite.
- **Redistribution Restrictions:** Public domain (US Federal Government work).
- **Live Test Result:** **PASS** (`HTTP 200 OK`)
  - `title`: `CISA Catalog of Known Exploited Vulnerabilities`
  - `catalogVersion`: `2026.12.07`
  - `dateReleased`: `2026-12-07T17:52:49.0146Z`
  - `count`: `1815`
  - `SampleKeys`: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, forensicTriage, notes, cwes`
  - **Sanitized Sample Record:**
    ```json
    {
      "cveID": "CVE-2026-145693",
      "vendorProject": "Microsoft",
      "product": "Exchange Server",
      "dateAdded": "2026-12-07",
      "dueDate": "2026-12-10",
      "knownRansomwareCampaignUse": "Unknown"
    }
    ```
- **Analytical Semantics:** Represents **exploited vulnerabilities (CVEs)**, NOT network IOCs. `dateAdded` is when CISA added it to KEV; `dueDate` is federal remediation deadline.

---

## 2. abuse.ch URLhaus

- **Endpoints:**
  - API: `https://urlhaus-api.abuse.ch/v1/`
  - CSV/JSON Dumps: Generated every 5 minutes.
- **Authentication:** **Mandatory free `Auth-Key`** via `https://auth.abuse.ch/` passed in HTTP header `Auth-Key: <YOUR-AUTH-KEY>`.
- **Live Test Result:** **PARTIAL (Endpoint Reachable, Auth Required)**
  - `HEAD https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1/` → `HTTP 401` (reachable; unauthenticated requests rejected).
- **Rate Limits & Polling:** Community tier is free for non-profit/personal/research use under fair-use principles. **Do not poll bulk dumps more frequently than every 5 minutes.**
- **Redistribution Restrictions:** Not CC0/public domain. Commercial use requires a paid Spamhaus/abuse.ch commercial license. Bulk redistribution/mirroring of raw feeds is restricted.
- **Schema & Semantics (from official docs):**
  - Identifier: `id` (URLhaus record ID), `url` (defang before display!).
  - Timestamps: `date_added` (`YYYY-MM-DD HH:MM:SS UTC`).
  - Status: `url_status` (`online` / `offline`).
  - Malware / Threat: `threat` (e.g., `malware_download`), `tags` (array of family/file-type tags), `urlhaus_reference`.
  - Geolocation: Not natively provided as GeoIP coordinates; requires resolving domain/IP separately (note: hosting IP != attacker location).

---

## 3. abuse.ch ThreatFox

- **Endpoint:** `https://threatfox-api.abuse.ch/api/v1/` (`POST` JSON, e.g., `{"query": "get_iocs", "days": 1}`)
- **Authentication:** **Mandatory free `Auth-Key`** via `https://auth.abuse.ch/` passed in HTTP header `Auth-Key: <YOUR-AUTH-KEY>`.
- **Live Test Result:** **PARTIAL (Endpoint Reachable, Auth Required)**
  - `HEAD https://threatfox-api.abuse.ch/api/v1/` → `HTTP 401` (reachable; unauthenticated requests rejected).
- **Rate Limits & Polling:** Free community tier under fair-use principles (dynamic rate limiting; excessive polling triggers `429`). Recommended polling: every 15–30 minutes.
- **Historical Data:** `get_iocs` supports `days` (1–7); full/recent CSV/ZIP exports filter out expired IOCs older than 6 months.
- **Redistribution Restrictions:** Same abuse.ch fair-use & Spamhaus commercial restrictions as URLhaus.
- **Schema & Semantics (from official docs):**
  - Identifier: `id` (ThreatFox IOC ID), `ioc`, `ioc_type` (`domain`, `ip:port`, `url`, `sha256_hash`, `md5_hash`).
  - Timestamps: `first_seen` (`YYYY-MM-DD HH:MM:SS UTC`), `last_seen` (`YYYY-MM-DD HH:MM:SS UTC` or `null`).
  - Status & Confidence: `confidence_level` (integer `0–100`, default `50`).
  - Malware Family: `malware` (Malpedia key, e.g., `win.dridex`) and `malware_printable` (e.g., `Dridex`).

---

## Credential Registration Steps (Manual User Action)
1. Register a free account at `https://auth.abuse.ch/`.
2. Generate a personal `Auth-Key`.
3. Store it in `D:\cyberpulse\.env` as `ABUSECH_AUTH_KEY=...` (never commit `.env`).
