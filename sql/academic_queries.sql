-- CyberPulse V2 — Academic SQL Demonstration Queries (CSE Data Science)
-- Run using the read-only `cyberpulse_reader` role.

-- Q1: Latest URL Status via ROW_NUMBER() (avoids inflating active URL counts across snapshots)
SELECT latest_url_status, COUNT(DISTINCT indicator_id) AS unique_urls
FROM vw_latest_url_status
GROUP BY latest_url_status
ORDER BY unique_urls DESC;

-- Q2: Daily Threat Activity, 7-Day Moving Average & Z-Score Anomaly Guard
SELECT
    reported_date_utc,
    daily_unique_iocs,
    moving_avg_7d,
    pct_change_prev_day,
    sample_days_7d,
    z_score_7d,
    anomaly_status
FROM vw_ioc_temporal_stats
ORDER BY reported_date_utc;

-- Q3: Pareto Analysis (Top 10 Malware Families & Cumulative Concentration %)
SELECT
    concentration_rank,
    malware_family,
    unique_indicators,
    pct_of_total,
    cumulative_pct,
    emerging_rank
FROM vw_malware_pareto
LIMIT 10;

-- Q4: Peak Reporting Hours (UTC Temporal Heatmap)
SELECT day_short_name, hour_utc, unique_indicators
FROM vw_ioc_hourly_heatmap
ORDER BY unique_indicators DESC
LIMIT 10;

-- Q5: Top 10 Exploited Vendors, Ransomware Share & Remediation Windows (CISA KEV)
SELECT
    vulnerability_rank,
    vendor_project,
    product,
    total_cves,
    ransomware_cves,
    pct_ransomware,
    avg_remediation_days
FROM vw_kev_vendor_product_analytics
LIMIT 10;

-- Q6: Honest Geographical Coverage & Unknown-Location Percentage
SELECT
    approx_infra_country,
    geo_source,
    is_unknown,
    unique_indicators,
    pct_of_indicators
FROM vw_infra_geo_coverage;

-- Q7: Pipeline Freshness & Collection Health
SELECT
    source_code,
    last_run_status,
    records_received,
    records_inserted,
    records_updated,
    duration_ms,
    last_successful_sync_utc
FROM vw_pipeline_health_latest
ORDER BY source_code;
