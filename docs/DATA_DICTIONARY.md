# CyberPulse — Phase 02: Data Dictionary

| Table | Column | Type | Semantics & Null/Unknown Handling |
| :--- | :--- | :--- | :--- |
| `dim_indicator` | `defanged_value` | `TEXT` | Safe display string (`hxxps://`, `[.]`); never clickable |
| `dim_indicator` | `first_seen_utc` / `last_seen_utc` | `TIMESTAMPTZ` | Earliest/latest UTC timestamp across sources (`LEAST`/`GREATEST` on upsert) |
| `stg_source_indicator_record` | `external_record_id` | `TEXT` | Native URLhaus `id` or ThreatFox `id` |
| `stg_source_indicator_record` | `confidence_level` | `SMALLINT` | Native ThreatFox `0–100` score; `NULL` for URLhaus (never fabricated) |
| `stg_source_indicator_record` | `source_reported_at_utc` | `TIMESTAMPTZ` | Native `date_added` / `first_seen` from feed, separate from collection time |
| `fact_indicator_status_snapshot` | `url_status` | `TEXT` | `'online'`, `'offline'`, or `'unknown'` |
| `dim_geo_asn` | `country_iso` / `country_name` | `CHAR(2)` / `TEXT` | `'XX'` / `'Unknown'` when GeoIP2 is unavailable; **approximate hosting location only** |
| `dim_exploited_vulnerability` | `known_ransomware_campaign_use` | `TEXT` | `'Known'` or `'Unknown'` directly from CISA KEV |
| `etl_collection_run` | `status` | `TEXT` | `'running'`, `'success'`, `'partial'`, or `'failed'` |
