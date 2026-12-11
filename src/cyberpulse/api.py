"""Lightweight FastAPI service for CyberPulse monitoring and analytics.

Uses the read-only `cyberpulse_reader` PostgreSQL role and parameterized SQL.
Never exposes credentials or clickable malicious URLs.
"""

from __future__ import annotations

from typing import Literal

import psycopg
from fastapi import FastAPI, HTTPException, Query

from .config import Settings, load_settings

app = FastAPI(
    title="CyberPulse Threat Intelligence API",
    description="Read-only programmatic access to CyberPulse PostgreSQL analytical views.",
    version="2.0.0",
)


def _readonly_dsn(settings: Settings) -> str:
    if settings.pg_user_readonly and settings.pg_password_readonly:
        return (
            f"host={settings.pg_host} port={settings.pg_port} dbname={settings.pg_database} "
            f"user={settings.pg_user_readonly} password={settings.pg_password_readonly} connect_timeout=5"
        )
    return settings.ingest_dsn()


@app.get("/health")
def health() -> dict[str, object]:
    """Verify API and PostgreSQL readiness without exposing credentials."""
    settings = load_settings()
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            row = conn.execute("SELECT 1").fetchone()
        return {"status": "ok", "database": "connected" if row == (1,) else "error"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {type(exc).__name__}") from exc


@app.get("/api/summary")
def api_summary() -> dict[str, object]:
    """Return strictly separated IOC, observation, and CISA KEV summary metrics."""
    settings = load_settings()
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            ioc_cnt = conn.execute("SELECT COUNT(*) FROM dim_indicator").fetchone()[0]
            obs_cnt = conn.execute("SELECT COUNT(*) FROM fact_indicator_observation").fetchone()[0]
            online_cnt = conn.execute(
                "SELECT COUNT(DISTINCT indicator_id) FROM vw_latest_url_status WHERE latest_url_status = %s",
                ("online",),
            ).fetchone()[0]
            kev_cnt = conn.execute("SELECT COUNT(*) FROM dim_exploited_vulnerability").fetchone()[0]
            ransom_cnt = conn.execute(
                "SELECT COUNT(*) FROM dim_exploited_vulnerability WHERE known_ransomware_campaign_use = %s",
                ("Known",),
            ).fetchone()[0]
            geo_cov = conn.execute(
                "SELECT COALESCE(SUM(pct_of_indicators) FILTER (WHERE is_unknown = FALSE), 0) FROM vw_infra_geo_coverage"
            ).fetchone()[0]
        return {
            "unique_indicators": int(ioc_cnt),
            "total_observations": int(obs_cnt),
            "current_online_malicious_urls": int(online_cnt),
            "known_exploited_vulnerabilities": int(kev_cnt),
            "ransomware_linked_kevs": int(ransom_cnt),
            "geoip_coverage_pct": float(geo_cov),
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Query failed: {type(exc).__name__}") from exc


@app.get("/api/feed-status")
def feed_status() -> list[dict[str, object]]:
    """Return latest collection status, counts, duration, and last sync per feed."""
    settings = load_settings()
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            rows = conn.execute(
                """
                SELECT source_code, source_name, last_run_status, records_received,
                       records_inserted, records_updated, records_rejected,
                       duration_ms, last_successful_sync_utc
                FROM vw_pipeline_health_latest
                ORDER BY source_code
                """
            ).fetchall()
        return [
            {
                "source_code": r[0],
                "source_name": r[1],
                "last_run_status": r[2],
                "records_received": r[3],
                "records_inserted": r[4],
                "records_updated": r[5],
                "records_rejected": r[6],
                "duration_ms": r[7],
                "last_successful_sync_utc": r[8].isoformat() if r[8] else None,
            }
            for r in rows
        ]
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Query failed: {type(exc).__name__}") from exc


@app.get("/api/threats")
def list_threats(
    source_code: Literal["urlhaus", "threatfox"] | None = Query(default=None),
    indicator_type: str | None = Query(default=None, max_length=20),
    url_status: Literal["online", "offline", "unknown"] | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=50000),
) -> dict[str, object]:
    """Return paginated defanged threat indicators (never clickable URLs)."""
    settings = load_settings()
    clauses = ["1=1"]
    params: list[object] = []

    if source_code:
        clauses.append("source_code = %s")
        params.append(source_code)
    if indicator_type:
        clauses.append("indicator_type = %s")
        params.append(indicator_type.strip().lower())
    if url_status:
        clauses.append("current_url_status = %s")
        params.append(url_status)

    where_sql = " AND ".join(clauses)
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM vw_live_ioc_overview WHERE {where_sql}",
                tuple(params),
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT indicator_id, indicator_type, defanged_value, source_code,
                       threat_category, malware_family, confidence_level,
                       current_url_status, source_reported_at_utc, approx_infra_country
                FROM vw_live_ioc_overview
                WHERE {where_sql}
                ORDER BY source_reported_at_utc DESC NULLS LAST, indicator_id DESC
                LIMIT %s OFFSET %s
                """,
                (*params, limit, offset),
            ).fetchall()
        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "indicator_id": r[0],
                    "indicator_type": r[1],
                    "defanged_value": r[2],
                    "source_code": r[3],
                    "threat_category": r[4],
                    "malware_family": r[5],
                    "confidence_level": r[6],
                    "current_url_status": r[7],
                    "source_reported_at_utc": r[8].isoformat() if r[8] else None,
                    "approx_infra_country": r[9],
                }
                for r in rows
            ],
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Query failed: {type(exc).__name__}") from exc


@app.get("/api/analytics/trends")
def analytics_trends(days: int = Query(default=30, ge=1, le=365)) -> dict[str, object]:
    """Return daily unique IOC counts, 7-day moving average, PoP growth, and anomaly flags."""
    settings = load_settings()
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            rows = conn.execute(
                """
                SELECT reported_date_utc, daily_unique_iocs, daily_source_records,
                       moving_avg_7d, pct_change_prev_day, sample_days_7d,
                       z_score_7d, anomaly_status
                FROM vw_ioc_temporal_stats
                ORDER BY reported_date_utc DESC
                LIMIT %s
                """,
                (days,),
            ).fetchall()
        return {
            "days_requested": days,
            "days_returned": len(rows),
            "series": [
                {
                    "reported_date_utc": r[0].isoformat(),
                    "daily_unique_iocs": int(r[1]),
                    "daily_source_records": int(r[2]),
                    "moving_avg_7d": float(r[3]) if r[3] is not None else None,
                    "pct_change_prev_day": float(r[4]) if r[4] is not None else None,
                    "sample_days_7d": int(r[5]),
                    "z_score_7d": float(r[6]) if r[6] is not None else None,
                    "anomaly_status": r[7],
                }
                for r in reversed(rows)
            ],
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Query failed: {type(exc).__name__}") from exc


@app.get("/api/analytics/malware")
def analytics_malware(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=5000),
) -> dict[str, object]:
    """Return Pareto malware family concentration and emerging rankings."""
    settings = load_settings()
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            total = conn.execute("SELECT COUNT(*) FROM vw_malware_pareto").fetchone()[0]
            rows = conn.execute(
                """
                SELECT malware_family, malpedia_key, unique_indicators, source_records,
                       avg_confidence, recent_48h_indicators, concentration_rank,
                       emerging_rank, pct_of_total, cumulative_pct
                FROM vw_malware_pareto
                ORDER BY concentration_rank
                LIMIT %s OFFSET %s
                """,
                (limit, offset),
            ).fetchall()
        return {
            "total_families": int(total),
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "malware_family": r[0],
                    "malpedia_key": r[1],
                    "unique_indicators": int(r[2]),
                    "source_records": int(r[3]),
                    "avg_confidence": float(r[4]) if r[4] is not None else None,
                    "recent_48h_indicators": int(r[5]),
                    "concentration_rank": int(r[6]),
                    "emerging_rank": int(r[7]),
                    "pct_of_total": float(r[8]) if r[8] is not None else 0.0,
                    "cumulative_pct": float(r[9]) if r[9] is not None else 0.0,
                }
                for r in rows
            ],
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Query failed: {type(exc).__name__}") from exc


@app.get("/api/vulnerabilities")
def list_vulnerabilities(
    vendor: str | None = Query(default=None, max_length=100),
    ransomware_only: bool = Query(default=False),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
) -> dict[str, object]:
    """Return paginated CISA KEV exploited vulnerabilities (strictly separate from IOCs)."""
    settings = load_settings()
    clauses = ["1=1"]
    params: list[object] = []

    if vendor:
        clauses.append("LOWER(vendor_project) LIKE %s")
        params.append(f"%{vendor.strip().lower()}%")
    if ransomware_only:
        clauses.append("known_ransomware_campaign_use = %s")
        params.append("Known")

    where_sql = " AND ".join(clauses)
    try:
        with psycopg.connect(_readonly_dsn(settings)) as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM vw_kev_vulnerability_summary WHERE {where_sql}",
                tuple(params),
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT cve_id, vendor_project, product, vulnerability_name,
                       date_added, due_date, known_ransomware_campaign_use
                FROM vw_kev_vulnerability_summary
                WHERE {where_sql}
                ORDER BY date_added DESC, cve_id DESC
                LIMIT %s OFFSET %s
                """,
                (*params, limit, offset),
            ).fetchall()
        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "cve_id": r[0],
                    "vendor_project": r[1],
                    "product": r[2],
                    "vulnerability_name": r[3],
                    "date_added": r[4].isoformat() if r[4] else None,
                    "due_date": r[5].isoformat() if r[5] else None,
                    "known_ransomware_campaign_use": r[6],
                }
                for r in rows
            ],
        }
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Query failed: {type(exc).__name__}") from exc
