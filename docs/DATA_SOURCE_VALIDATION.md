# CyberPulse — Phase 01: Data Source Validation

## 1. CISA Known Exploited Vulnerabilities (KEV)
- **URL:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **Auth:** None | **Cost:** Free | **License:** US Gov Public Domain
- **Live Validation:** **PASS** (`HTTP 200`, `1,815` CVEs, `catalogVersion: 2026.12.07`, `1,346.4 ms`)
- **Polling Interval:** Every `6–24 hours` (catalog updates daily).
- **Fields:** `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, `cwes`.
- **Semantic Rule:** Represents **exploited CVEs**, never IOCs.

## 2. abuse.ch URLhaus
- **URL:** `https://urlhaus-api.abuse.ch/v1/` (Note: legacy unauthenticated `/downloads/csv_recent/` returned `HTTP 410 Gone` during Phase 01 testing).
- **Auth:** Mandatory free `Auth-Key` via `https://auth.abuse.ch/` (`Auth-Key: <KEY>` header).
- **Live Validation:** **PARTIAL** (`HEAD` → `HTTP 401` on `urlhaus-api.abuse.ch/v1/urls/recent/limit/1/`).
- **Polling Interval:** `>= 5 minutes` (fair-use rule; bulk dumps refresh every 5 min).
- **Fields:** `id`, `date_added` (UTC), `url` (must defang for display), `url_status` (`online`/`offline`), `threat`, `tags`, `urlhaus_reference`.

## 3. abuse.ch ThreatFox
- **URL:** `https://threatfox-api.abuse.ch/api/v1/` (`POST` JSON `{"query": "get_iocs", "days": 1}`)
- **Auth:** Mandatory free `Auth-Key` via `https://auth.abuse.ch/` (`Auth-Key: <KEY>` header).
- **Live Validation:** **PARTIAL** (`HEAD` → `HTTP 401`).
- **Polling Interval:** `15–30 minutes` (fair-use; dynamic `429` rate limiting).
- **Fields:** `id`, `ioc`, `ioc_type`, `confidence_level` (`0–100`), `malware`, `malware_printable`, `first_seen` (UTC), `last_seen` (UTC or `null`).

## 4. MaxMind GeoLite2 (Optional Infrastructure Enrichment)
- **Library:** `geoip2 5.4.0` (`Apache-2.0`) — **PASS** (installed & imported in sandbox).
- **Auth:** Free MaxMind account required to download `GeoLite2-City.mmdb` / `GeoLite2-ASN.mmdb` (EULA).
- **Semantic Rule:** Represents **approximate hosting/infrastructure location**, never attacker or victim location.
