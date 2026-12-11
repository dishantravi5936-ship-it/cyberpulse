-- CyberPulse V2 Phase 1: Strengthened SQL Analytics Layer
-- Demonstrates CTEs, Window Functions, ROW_NUMBER, Moving Averages, Pareto Ranking,
-- Statistical Anomaly Detection (with min-sample guard), and Strict Data Integrity.

-- Performance indexes for DirectQuery and FastAPI analytical queries
CREATE INDEX IF NOT EXISTS idx_fact_snap_sr_captured
    ON fact_indicator_status_snapshot (source_record_id, captured_at_utc DESC, snapshot_id DESC);
CREATE INDEX IF NOT EXISTS idx_stg_malware_source
    ON stg_source_indicator_record (malware_family_id, source_id);

-- 1. Latest Malicious URL Status using ROW_NUMBER() (never inflates active counts)
CREATE OR REPLACE VIEW vw_latest_url_status AS
WITH ranked_snapshots AS (
    SELECT
        ss.source_record_id,
        ss.indicator_id,
        ss.url_status,
        ss.captured_at_utc,
        ROW_NUMBER() OVER (
            PARTITION BY ss.source_record_id
            ORDER BY ss.captured_at_utc DESC, ss.snapshot_id DESC
        ) AS rn
    FROM fact_indicator_status_snapshot ss
)
SELECT
    rs.source_record_id,
    rs.indicator_id,
    i.defanged_value,
    s.source_code,
    rs.url_status AS latest_url_status,
    rs.captured_at_utc AS status_captured_at_utc
FROM ranked_snapshots rs
JOIN dim_indicator i ON i.indicator_id = rs.indicator_id
JOIN stg_source_indicator_record sr ON sr.source_record_id = rs.source_record_id
JOIN dim_source s ON s.source_id = sr.source_id
WHERE rs.rn = 1;

-- 2. Daily Threat Activity with 7-Day Moving Average, PoP Growth & Z-Score Anomaly Guard
CREATE OR REPLACE VIEW vw_ioc_temporal_stats AS
WITH daily_counts AS (
    SELECT
        (sr.source_reported_at_utc AT TIME ZONE 'UTC')::date AS reported_date_utc,
        COUNT(DISTINCT sr.indicator_id) AS daily_unique_iocs,
        COUNT(DISTINCT sr.source_record_id) AS daily_source_records
    FROM stg_source_indicator_record sr
    WHERE sr.source_reported_at_utc IS NOT NULL
    GROUP BY 1
),
windowed AS (
    SELECT
        reported_date_utc,
        daily_unique_iocs,
        daily_source_records,
        ROUND(AVG(daily_unique_iocs) OVER (
            ORDER BY reported_date_utc
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ), 2) AS moving_avg_7d,
        LAG(daily_unique_iocs) OVER (ORDER BY reported_date_utc) AS prev_day_iocs,
        COUNT(*) OVER (
            ORDER BY reported_date_utc
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ) AS sample_days_7d,
        STDDEV_SAMP(daily_unique_iocs) OVER (
            ORDER BY reported_date_utc
            ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
        ) AS stddev_7d
    FROM daily_counts
)
SELECT
    reported_date_utc,
    daily_unique_iocs,
    daily_source_records,
    moving_avg_7d,
    prev_day_iocs,
    CASE
        WHEN prev_day_iocs IS NULL OR prev_day_iocs = 0 THEN NULL
        ELSE ROUND(((daily_unique_iocs - prev_day_iocs)::numeric / prev_day_iocs) * 100.0, 2)
    END AS pct_change_prev_day,
    sample_days_7d,
    CASE
        WHEN sample_days_7d < 7 OR stddev_7d IS NULL OR stddev_7d = 0 THEN NULL
        ELSE ROUND(((daily_unique_iocs - moving_avg_7d) / stddev_7d)::numeric, 2)
    END AS z_score_7d,
    CASE
        WHEN sample_days_7d < 7 OR stddev_7d IS NULL OR stddev_7d = 0 THEN 'INSUFFICIENT_DATA'
        WHEN ((daily_unique_iocs - moving_avg_7d) / stddev_7d) >= 2.0 THEN 'SPIKE'
        WHEN ((daily_unique_iocs - moving_avg_7d) / stddev_7d) >= 1.0 THEN 'ELEVATED'
        ELSE 'NORMAL'
    END AS anomaly_status
FROM windowed
ORDER BY reported_date_utc;

-- 3. Hourly & Day-of-Week Temporal Activity Heatmap (UTC)
CREATE OR REPLACE VIEW vw_ioc_hourly_heatmap AS
SELECT
    EXTRACT(ISODOW FROM (sr.source_reported_at_utc AT TIME ZONE 'UTC'))::smallint AS day_of_week_num,
    TRIM(TO_CHAR(sr.source_reported_at_utc AT TIME ZONE 'UTC', 'Dy')) AS day_short_name,
    EXTRACT(HOUR FROM (sr.source_reported_at_utc AT TIME ZONE 'UTC'))::smallint AS hour_utc,
    COUNT(DISTINCT sr.indicator_id) AS unique_indicators,
    COUNT(DISTINCT sr.source_record_id) AS source_records
FROM stg_source_indicator_record sr
WHERE sr.source_reported_at_utc IS NOT NULL
GROUP BY 1, 2, 3
ORDER BY 1, 3;

-- 4. Malware Family Concentration, Pareto Analysis & Emerging Families
CREATE OR REPLACE VIEW vw_malware_pareto AS
WITH fam_counts AS (
    SELECT
        MAX(mf.printable_name) AS malware_family,
        MAX(mf.malpedia_key) AS malpedia_key,
        COUNT(DISTINCT sr.indicator_id) AS unique_indicators,
        COUNT(DISTINCT sr.source_record_id) AS source_records,
        ROUND(AVG(sr.confidence_level)::numeric, 1) AS avg_confidence,
        COUNT(DISTINCT sr.indicator_id) FILTER (
            WHERE sr.source_reported_at_utc >= (NOW() AT TIME ZONE 'UTC') - INTERVAL '48 hours'
        ) AS recent_48h_indicators,
        MAX(sr.source_reported_at_utc) AS latest_reported_at_utc
    FROM stg_source_indicator_record sr
    JOIN dim_malware_family mf ON mf.malware_family_id = sr.malware_family_id
    WHERE mf.canonical_name <> 'unknown'
    GROUP BY LOWER(TRIM(mf.printable_name))
),
pareto AS (
    SELECT
        *,
        SUM(unique_indicators) OVER () AS total_known_malware_iocs,
        SUM(unique_indicators) OVER (
            ORDER BY unique_indicators DESC, malware_family ASC
            ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
        ) AS running_total_iocs,
        RANK() OVER (ORDER BY unique_indicators DESC, malware_family ASC) AS concentration_rank,
        RANK() OVER (ORDER BY recent_48h_indicators DESC, avg_confidence DESC NULLS LAST) AS emerging_rank
    FROM fam_counts
)
SELECT
    malware_family,
    malpedia_key,
    unique_indicators,
    source_records,
    avg_confidence,
    recent_48h_indicators,
    latest_reported_at_utc,
    concentration_rank,
    emerging_rank,
    ROUND((unique_indicators::numeric / NULLIF(total_known_malware_iocs, 0)) * 100.0, 2) AS pct_of_total,
    ROUND((running_total_iocs::numeric / NULLIF(total_known_malware_iocs, 0)) * 100.0, 2) AS cumulative_pct
FROM pareto
ORDER BY concentration_rank;

-- 5. Threat Category & Indicator Type Relationships
CREATE OR REPLACE VIEW vw_threat_category_matrix AS
SELECT
    s.source_code,
    s.source_name,
    tc.category_code AS threat_category,
    it.type_code AS indicator_type,
    COUNT(DISTINCT sr.indicator_id) AS unique_indicators,
    COUNT(DISTINCT sr.source_record_id) AS source_records,
    ROUND(AVG(sr.confidence_level)::numeric, 1) AS avg_confidence
FROM stg_source_indicator_record sr
JOIN dim_source s ON s.source_id = sr.source_id
JOIN dim_threat_category tc ON tc.threat_category_id = sr.threat_category_id
JOIN dim_indicator i ON i.indicator_id = sr.indicator_id
JOIN dim_indicator_type it ON it.indicator_type_id = i.indicator_type_id
GROUP BY s.source_code, s.source_name, tc.category_code, it.type_code;

-- 6. Exploited Vulnerability Vendor/Product Concentration & Remediation Deadlines (Strictly Separate from IOCs)
CREATE OR REPLACE VIEW vw_kev_vendor_product_analytics AS
SELECT
    vendor_project,
    product,
    COUNT(*) AS total_cves,
    COUNT(*) FILTER (WHERE known_ransomware_campaign_use = 'Known') AS ransomware_cves,
    ROUND(
        (COUNT(*) FILTER (WHERE known_ransomware_campaign_use = 'Known')::numeric / NULLIF(COUNT(*), 0)) * 100.0,
        2
    ) AS pct_ransomware,
    ROUND(AVG((due_date - date_added))::numeric, 1) AS avg_remediation_days,
    COUNT(*) FILTER (WHERE due_date IS NOT NULL AND due_date < CURRENT_DATE) AS past_due_count,
    MIN(date_added) AS earliest_date_added,
    MAX(date_added) AS latest_date_added,
    RANK() OVER (ORDER BY COUNT(*) DESC, vendor_project ASC, product ASC) AS vulnerability_rank
FROM dim_exploited_vulnerability
GROUP BY vendor_project, product;

-- 7. Infrastructure Geography Coverage & Unknown Exposure (Never Fabricates Locations)
CREATE OR REPLACE VIEW vw_infra_geo_coverage AS
WITH base AS (
    SELECT
        COALESCE(g.country_iso, 'XX') AS approx_infra_country_iso,
        COALESCE(g.country_name, 'Unknown') AS approx_infra_country,
        COALESCE(g.asn_org, 'Unknown') AS approx_infra_asn_org,
        COALESCE(g.geo_source, 'unavailable') AS geo_source,
        COALESCE(g.is_unknown, TRUE) AS is_unknown,
        COUNT(DISTINCT i.indicator_id) AS unique_indicators
    FROM dim_indicator i
    LEFT JOIN dim_geo_asn g ON g.geo_asn_id = i.geo_asn_id
    GROUP BY 1, 2, 3, 4, 5
)
SELECT
    approx_infra_country_iso,
    approx_infra_country,
    approx_infra_asn_org,
    geo_source,
    is_unknown,
    unique_indicators,
    ROUND((unique_indicators::numeric / NULLIF(SUM(unique_indicators) OVER (), 0)) * 100.0, 2) AS pct_of_indicators
FROM base
ORDER BY unique_indicators DESC;
