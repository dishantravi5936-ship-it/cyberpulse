-- CyberPulse Phase 02: DirectQuery Indexes & Analytical Views

-- Indexes for Power BI DirectQuery filtering & joins
CREATE INDEX IF NOT EXISTS idx_dim_indicator_last_seen ON dim_indicator (last_seen_utc DESC);
CREATE INDEX IF NOT EXISTS idx_stg_source_reported ON stg_source_indicator_record (source_id, source_reported_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_fact_obs_date_indicator ON fact_indicator_observation (date_key, indicator_id);
CREATE INDEX IF NOT EXISTS idx_fact_snap_date_status ON fact_indicator_status_snapshot (date_key, url_status);
CREATE INDEX IF NOT EXISTS idx_kev_date_added ON dim_exploited_vulnerability (date_added DESC);
CREATE INDEX IF NOT EXISTS idx_etl_run_source_finished ON etl_collection_run (source_id, finished_at_utc DESC);

-- View 1: Live IOC Overview (distinct indicators with latest source metadata & approximate hosting geo)
CREATE OR REPLACE VIEW vw_live_ioc_overview AS
SELECT
    i.indicator_id,
    it.type_code AS indicator_type,
    i.defanged_value,
    s.source_code,
    s.source_name,
    sr.external_record_id,
    tc.category_code AS threat_category,
    mf.printable_name AS malware_family,
    sr.confidence_level,
    COALESCE(latest_snap.url_status, 'unknown') AS current_url_status,
    sr.source_reported_at_utc,
    i.first_seen_utc,
    i.last_seen_utc,
    COALESCE(g.country_iso, 'XX') AS approx_infra_country_iso,
    COALESCE(g.country_name, 'Unknown') AS approx_infra_country,
    COALESCE(g.asn_org, 'Unknown') AS approx_infra_asn_org,
    COALESCE(g.geo_source, 'unavailable') AS geo_source
FROM stg_source_indicator_record sr
JOIN dim_indicator i ON i.indicator_id = sr.indicator_id
JOIN dim_indicator_type it ON it.indicator_type_id = i.indicator_type_id
JOIN dim_source s ON s.source_id = sr.source_id
JOIN dim_threat_category tc ON tc.threat_category_id = sr.threat_category_id
JOIN dim_malware_family mf ON mf.malware_family_id = sr.malware_family_id
LEFT JOIN dim_geo_asn g ON g.geo_asn_id = i.geo_asn_id
LEFT JOIN LATERAL (
    SELECT ss.url_status
    FROM fact_indicator_status_snapshot ss
    WHERE ss.source_record_id = sr.source_record_id
    ORDER BY ss.captured_at_utc DESC
    LIMIT 1
) latest_snap ON TRUE;

-- View 2: Exploited Vulnerabilities (strictly separate from IOCs)
CREATE OR REPLACE VIEW vw_kev_vulnerability_summary AS
SELECT
    cve_id,
    vendor_project,
    product,
    vulnerability_name,
    date_added,
    due_date,
    known_ransomware_campaign_use,
    cwes,
    updated_at_utc
FROM dim_exploited_vulnerability;

-- View 3: Pipeline Health & Last Successful Sync
CREATE OR REPLACE VIEW vw_pipeline_health_latest AS
SELECT DISTINCT ON (s.source_id)
    s.source_code,
    s.source_name,
    r.run_id,
    r.status AS last_run_status,
    r.started_at_utc,
    r.finished_at_utc,
    r.records_received,
    r.records_inserted,
    r.records_updated,
    r.records_rejected,
    r.duration_ms,
    r.error_message,
    (
        SELECT MAX(ok.finished_at_utc)
        FROM etl_collection_run ok
        WHERE ok.source_id = s.source_id AND ok.status = 'success'
    ) AS last_successful_sync_utc
FROM dim_source s
LEFT JOIN etl_collection_run r ON r.source_id = s.source_id
ORDER BY s.source_id, r.started_at_utc DESC NULLS LAST;

-- View 4: Canonical Unique Indicators (1 row per unique indicator, with explicit observation_count)
CREATE OR REPLACE VIEW vw_unique_indicators AS
SELECT
    i.indicator_id,
    it.type_code AS indicator_type,
    i.defanged_value,
    i.first_seen_utc,
    i.last_seen_utc,
    COALESCE(g.country_iso, 'XX') AS approx_infra_country_iso,
    COALESCE(g.country_name, 'Unknown') AS approx_infra_country,
    COALESCE(g.asn_org, 'Unknown') AS approx_infra_asn_org,
    COUNT(DISTINCT sr.source_record_id) AS source_record_count,
    COUNT(DISTINCT fo.observation_id) AS observation_count
FROM dim_indicator i
JOIN dim_indicator_type it ON it.indicator_type_id = i.indicator_type_id
LEFT JOIN dim_geo_asn g ON g.geo_asn_id = i.geo_asn_id
LEFT JOIN stg_source_indicator_record sr ON sr.indicator_id = i.indicator_id
LEFT JOIN fact_indicator_observation fo ON fo.indicator_id = i.indicator_id
GROUP BY
    i.indicator_id, it.type_code, i.defanged_value,
    i.first_seen_utc, i.last_seen_utc,
    g.country_iso, g.country_name, g.asn_org;

-- View 5: Historical Daily IOC Trend (strictly by source_reported_at_utc, never collection time)
CREATE OR REPLACE VIEW vw_ioc_daily_trend AS
SELECT
    (sr.source_reported_at_utc AT TIME ZONE 'UTC')::date AS reported_date_utc,
    s.source_code,
    it.type_code AS indicator_type,
    COUNT(DISTINCT sr.indicator_id) AS unique_indicators_reported,
    COUNT(DISTINCT sr.source_record_id) AS source_records_reported
FROM stg_source_indicator_record sr
JOIN dim_source s ON s.source_id = sr.source_id
JOIN dim_indicator i ON i.indicator_id = sr.indicator_id
JOIN dim_indicator_type it ON it.indicator_type_id = i.indicator_type_id
WHERE sr.source_reported_at_utc IS NOT NULL
GROUP BY 1, 2, 3;
