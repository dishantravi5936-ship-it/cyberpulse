# CyberPulse — Phase 00: Preliminary Data Contracts

These contracts enforce **analytical correctness** by separating distinct threat-intelligence entities and preventing common CTI modeling errors.

---

## Core Analytical Guardrails
1. **Reported Indicators ≠ Confirmed Attacks:** An IOC in URLhaus/ThreatFox is a community-reported malicious artifact, not evidence of a breach in a monitored organization.
2. **Infrastructure Location ≠ Attacker Location:** GeoIP/ASN data on a hosting IP reflects server/CDN/compromised-host location, never attacker attribution.
3. **No Invented Severity Scores:** Do not fabricate composite 0–100 risk scores. Expose native source attributes (`confidence_level`, `url_status`, `knownRansomwareCampaignUse`, `dueDate`).
4. **Never Mix Vulnerabilities with IOCs:** CISA KEV CVE counts and URLhaus/ThreatFox IOC counts must live in separate fact/dimension tables and separate KPIs.

---

## Preliminary Entity Contracts

### 1. `etl_collection_run` (Feed Collection Runs)
Tracks every ingestion job execution for auditability and freshness monitoring.
- `run_id` (PK, UUID/BIGSERIAL)
- `source_name` (`cisa_kev` | `urlhaus` | `threatfox`)
- `started_at_utc`, `finished_at_utc` (TIMESTAMPTZ)
- `status` (`success` | `partial` | `failed`)
- `records_fetched`, `records_inserted`, `records_updated` (INT)
- `error_summary` (TEXT, nullable)

### 2. `dim_indicator` (Unique Indicators)
Canonical deduplicated indicator registry.
- `indicator_id` (PK, BIGSERIAL)
- `ioc_type` (`url` | `domain` | `ip_port` | `sha256` | `md5`)
- `normalized_value` (TEXT, UNIQUE with `ioc_type`)
- `defanged_display` (TEXT — safe `hxxp://` / `[.]` display string)
- `first_seen_utc`, `last_seen_utc` (TIMESTAMPTZ)

### 3. `stg_source_indicator_record` (Source-Specific Indicator Records)
Preserves raw source-level identity and native metadata without overwriting across feeds.
- `source_record_id` (PK, BIGSERIAL)
- `indicator_id` (FK → `dim_indicator`)
- `source_name` (`urlhaus` | `threatfox`)
- `external_id` (TEXT — native URLhaus/ThreatFox ID)
- `native_threat_type`, `malware_family`, `malware_printable` (TEXT)
- `native_confidence_level` (SMALLINT, nullable; ThreatFox 0–100)
- `tags` (TEXT[])
- `source_reference_url` (TEXT)

### 4. `fact_indicator_observation` (Indicator Observations)
Immutable log of each time a feed run observed/reported a source indicator record.
- `observation_id` (PK, BIGSERIAL)
- `run_id` (FK → `etl_collection_run`)
- `source_record_id` (FK → `stg_source_indicator_record`)
- `observed_at_utc` (TIMESTAMPTZ)

### 5. `fact_indicator_status_snapshot` (Historical Status Snapshots)
Tracks state transitions over time (e.g., URLhaus `online` vs `offline`) without mutating history.
- `snapshot_id` (PK, BIGSERIAL)
- `run_id` (FK → `etl_collection_run`)
- `source_record_id` (FK → `stg_source_indicator_record`)
- `url_status` (`online` | `offline` | `unknown`)
- `captured_at_utc` (TIMESTAMPTZ)

### 6. `dim_exploited_vulnerability` (Exploited Vulnerabilities — CISA KEV)
Strictly separated vulnerability catalog.
- `cve_id` (PK, TEXT — e.g., `CVE-2026-145693`)
- `vendor_project`, `product`, `vulnerability_name` (TEXT)
- `date_added` (DATE), `due_date` (DATE)
- `known_ransomware_campaign_use` (TEXT — `Known` | `Unknown`)
- `short_description`, `required_action` (TEXT)
- `cwes` (TEXT[])
- `last_synced_run_id` (FK → `etl_collection_run`)
