-- Read-only analytical view for per-source collection history, latency, and honest freshness/health.
CREATE OR REPLACE VIEW public.vw_source_collection_history AS
WITH latest_success AS (
    SELECT
        r.source_id,
        MAX(COALESCE(r.finished_at_utc, r.started_at_utc)) AS last_successful_sync_utc
    FROM public.etl_collection_run r
    WHERE r.status IN ('success', 'partial')
    GROUP BY r.source_id
),
ranked_runs AS (
    SELECT
        s.source_code,
        s.source_name,
        CASE s.source_code
            WHEN 'cisa_kev' THEN 'Exploited vulnerability intelligence'
            WHEN 'threatfox' THEN 'Malware and threat indicators'
            WHEN 'urlhaus' THEN 'Malicious URL intelligence'
            ELSE 'Threat intelligence feed'
        END AS source_role,
        s.poll_interval_seconds,
        r.run_id,
        r.status AS run_status,
        COALESCE(r.records_received, 0) AS records_received,
        COALESCE(r.records_inserted, 0) AS records_inserted,
        COALESCE(r.records_updated, 0) AS records_updated,
        COALESCE(r.duration_ms, 0) AS duration_ms,
        ROUND(COALESCE(r.duration_ms, 0)::numeric / 1000.0, 2) AS duration_sec,
        r.started_at_utc AT TIME ZONE 'UTC' AS started_at_utc,
        COALESCE(r.finished_at_utc, r.started_at_utc) AT TIME ZONE 'UTC' AS finished_at_utc,
        ls.last_successful_sync_utc AT TIME ZONE 'UTC' AS last_successful_sync_utc,
        GREATEST(0, EXTRACT(EPOCH FROM (NOW() - ls.last_successful_sync_utc)))::bigint AS elapsed_seconds,
        ROW_NUMBER() OVER (PARTITION BY s.source_code ORDER BY r.started_at_utc DESC, r.run_id DESC) AS run_seq
    FROM public.etl_collection_run r
    JOIN public.dim_source s ON s.source_id = r.source_id
    LEFT JOIN latest_success ls ON ls.source_id = r.source_id
)
SELECT
    source_code,
    source_name,
    source_role,
    poll_interval_seconds,
    run_id,
    run_status,
    CASE
        WHEN run_status = 'running' THEN 'COLLECTING'
        WHEN run_status = 'failed' THEN 'FAILED'
        WHEN last_successful_sync_utc IS NULL THEN 'STALE'
        WHEN elapsed_seconds > GREATEST(poll_interval_seconds * 2, 3600) THEN 'STALE'
        WHEN run_status = 'partial' THEN 'PARTIAL'
        ELSE 'HEALTHY'
    END AS health_status,
    records_received,
    records_inserted,
    records_updated,
    duration_ms,
    duration_sec,
    started_at_utc,
    finished_at_utc,
    last_successful_sync_utc,
    elapsed_seconds,
    run_seq,
    (run_seq = 1) AS is_latest
FROM ranked_runs
WHERE run_seq <= 20;

GRANT SELECT ON public.vw_source_collection_history TO cyberpulse_reader;
