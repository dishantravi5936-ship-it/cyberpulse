# CyberPulse — Phase 02: PostgreSQL Database Schema

Implemented in `sql/001_roles_and_db.sql.template`, `sql/002_schema.sql`, and `sql/003_views_and_indexes.sql`.

## Entity Separation & Table Grains

| Table | Type | Grain / Uniqueness | Purpose |
| :--- | :--- | :--- | :--- |
| `dim_date` | Dimension | `1 row per UTC calendar date` (`date_key` YYYYMMDD) | Calendar slicing |
| `dim_source` | Dimension | `1 row per threat feed` (`source_code` UNIQUE) | Provenance & poll cadence |
| `dim_indicator_type` | Dimension | `1 row per IOC type` (`type_code` UNIQUE) | `url`, `domain`, `ip`, `ip_port`, `sha256`, `md5`, `sha1` |
| `dim_threat_category` | Dimension | `1 row per threat category` (`category_code` UNIQUE) | `malware_download`, `botnet_cc`, etc. |
| `dim_malware_family` | Dimension | `1 row per malware family` (`canonical_name` UNIQUE) | Malware taxonomy |
| `dim_geo_asn` | Dimension | `1 row per public IP` (`ip_address` UNIQUE) + `1 Unknown sentinel` | Approximate hosting geo/ASN |
| `dim_indicator` | Dimension | `1 row per unique (indicator_type_id, normalized_value)` | Canonical deduplicated IOC |
| `stg_source_indicator_record` | Staging / Bridge | `1 row per (source_id, external_record_id)` | Preserves source-specific ID, tags, confidence, timestamps |
| `etl_collection_run` | Operational | `1 row per collector execution` (`run_id` PK) | Pipeline health & audit |
| `fact_indicator_observation` | Fact | `1 observation of 1 source record in 1 run` (`(run_id, source_record_id)` UNIQUE) | Sightings without inflating unique IOC counts |
| `fact_indicator_status_snapshot` | Fact | `1 status state of 1 source record in 1 run` (`(run_id, source_record_id)` UNIQUE) | Historical `online`/`offline` tracking |
| `dim_exploited_vulnerability` | Dimension (KEV) | `1 row per CVE` (`cve_id` PK) | **Strictly separated from IOCs** |

## Analytical Views (for Power BI DirectQuery)
- `vw_live_ioc_overview`: Joins `stg_source_indicator_record`, `dim_indicator`, `dim_source`, `dim_malware_family`, `dim_geo_asn`, and latest `fact_indicator_status_snapshot`.
- `vw_kev_vulnerability_summary`: Exposes CISA KEV CVEs separately.
- `vw_pipeline_health_latest`: Exposes latest run status, counts, duration, and `last_successful_sync_utc` per source.
- `vw_unique_indicators`: One row per canonical indicator (`dim_indicator`), exposing `source_record_count` and `observation_count` explicitly.
- `vw_ioc_daily_trend`: Historical daily counts grouped strictly by `source_reported_at_utc::date` (never collection time).
