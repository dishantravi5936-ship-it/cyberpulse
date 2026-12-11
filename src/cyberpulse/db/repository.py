"""Idempotent PostgreSQL persistence for CyberPulse threat intelligence."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import psycopg

from ..enrichment.geoip import OptionalGeoIP2Enricher
from ..models import CollectionRunResult, KevVulnerability, NormalizedIndicatorRecord


def _utc_date_key(dt: datetime) -> int:
    utc_dt = dt.astimezone(timezone.utc)
    return int(utc_dt.strftime("%Y%m%d"))


def _ensure_date_row(conn: psycopg.Connection[Any], dt: datetime) -> int:
    utc_dt = dt.astimezone(timezone.utc)
    d = utc_dt.date()
    date_key = int(d.strftime("%Y%m%d"))
    conn.execute(
        """
        INSERT INTO dim_date (
            date_key, full_date, year_num, quarter_num, month_num,
            month_name, day_of_month, day_of_week, iso_week
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (date_key) DO NOTHING
        """,
        (
            date_key,
            d,
            d.year,
            (d.month - 1) // 3 + 1,
            d.month,
            d.strftime("%B"),
            d.day,
            d.isoweekday(),
            d.isocalendar().week,
        ),
    )
    return date_key


def start_collection_run(
    conn: psycopg.Connection[Any], source_code: str, started_at_utc: datetime
) -> int:
    """Insert a 'running' etl_collection_run record and return run_id."""
    row = conn.execute(
        """
        INSERT INTO etl_collection_run (source_id, started_at_utc, status)
        SELECT source_id, %s, 'running'
        FROM dim_source
        WHERE source_code = %s
        RETURNING run_id
        """,
        (started_at_utc, source_code),
    ).fetchone()
    if not row:
        raise ValueError(f"Unknown source_code in dim_source: {source_code!r}")
    return int(row[0])


def finish_collection_run(
    conn: psycopg.Connection[Any], run_id: int, result: CollectionRunResult
) -> None:
    """Update etl_collection_run with final counts and status."""
    conn.execute(
        """
        UPDATE etl_collection_run
        SET finished_at_utc = %s,
            status = %s,
            records_received = %s,
            records_inserted = %s,
            records_updated = %s,
            records_rejected = %s,
            duration_ms = %s,
            error_message = %s
        WHERE run_id = %s
        """,
        (
            result.finished_at_utc,
            result.status,
            result.records_received,
            result.records_inserted,
            result.records_updated,
            result.records_rejected,
            result.duration_ms,
            result.error_message,
            run_id,
        ),
    )


def upsert_kev_vulnerabilities(
    conn: psycopg.Connection[Any],
    records: list[KevVulnerability],
    run_id: int,
) -> tuple[int, int]:
    """Idempotently upsert CISA KEV vulnerabilities. Returns (inserted, updated)."""
    inserted = 0
    updated = 0
    src_row = conn.execute(
        "SELECT source_id FROM dim_source WHERE source_code = 'cisa_kev'"
    ).fetchone()
    if not src_row:
        raise ValueError("dim_source missing 'cisa_kev'")
    source_id = int(src_row[0])

    for rec in records:
        row = conn.execute(
            """
            INSERT INTO dim_exploited_vulnerability (
                cve_id, source_id, vendor_project, product, vulnerability_name,
                date_added, due_date, known_ransomware_campaign_use,
                short_description, required_action, cwes, last_run_id, updated_at_utc
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
            ON CONFLICT (cve_id) DO UPDATE SET
                vendor_project = EXCLUDED.vendor_project,
                product = EXCLUDED.product,
                vulnerability_name = EXCLUDED.vulnerability_name,
                due_date = EXCLUDED.due_date,
                known_ransomware_campaign_use = EXCLUDED.known_ransomware_campaign_use,
                short_description = EXCLUDED.short_description,
                required_action = EXCLUDED.required_action,
                cwes = EXCLUDED.cwes,
                last_run_id = EXCLUDED.last_run_id,
                updated_at_utc = NOW()
            RETURNING (xmax = 0) AS is_insert
            """,
            (
                rec.cve_id,
                source_id,
                rec.vendor_project,
                rec.product,
                rec.vulnerability_name,
                rec.date_added,
                rec.due_date,
                rec.known_ransomware_campaign_use,
                rec.short_description,
                rec.required_action,
                rec.cwes,
                run_id,
            ),
        ).fetchone()
        if row and row[0]:
            inserted += 1
        else:
            updated += 1

    return inserted, updated


def upsert_indicator_records(
    conn: psycopg.Connection[Any],
    records: list[NormalizedIndicatorRecord],
    run_id: int,
    observed_at_utc: datetime,
    geo_enricher: OptionalGeoIP2Enricher | None = None,
) -> tuple[int, int]:
    """Idempotently upsert indicators, source records, observations, and snapshots."""
    inserted = 0
    updated = 0
    date_key = _ensure_date_row(conn, observed_at_utc)

    for rec in records:
        geo_id = _resolve_geo_id(conn, rec.ip_for_geo, geo_enricher)
        first_seen = rec.source_reported_at_utc or observed_at_utc
        last_seen = rec.source_last_seen_utc or rec.source_reported_at_utc or observed_at_utc

        ind_row = conn.execute(
            """
            INSERT INTO dim_indicator (
                indicator_type_id, normalized_value, defanged_value, geo_asn_id,
                first_seen_utc, last_seen_utc, updated_at_utc
            )
            SELECT it.indicator_type_id, %s, %s, %s, %s, %s, NOW()
            FROM dim_indicator_type it
            WHERE it.type_code = %s
            ON CONFLICT (indicator_type_id, normalized_value) DO UPDATE SET
                first_seen_utc = LEAST(dim_indicator.first_seen_utc, EXCLUDED.first_seen_utc),
                last_seen_utc = GREATEST(dim_indicator.last_seen_utc, EXCLUDED.last_seen_utc),
                geo_asn_id = COALESCE(dim_indicator.geo_asn_id, EXCLUDED.geo_asn_id),
                updated_at_utc = NOW()
            RETURNING indicator_id
            """,
            (rec.normalized_value, rec.defanged_value, geo_id, first_seen, last_seen, rec.indicator_type),
        ).fetchone()
        indicator_id = int(ind_row[0])

        conn.execute(
            """
            INSERT INTO dim_threat_category (category_code, description)
            SELECT %s, %s
            WHERE NOT EXISTS (
                SELECT 1 FROM dim_threat_category WHERE category_code = %s
            )
            """,
            (rec.threat_category, rec.threat_category, rec.threat_category),
        )
        conn.execute(
            """
            INSERT INTO dim_malware_family (canonical_name, printable_name, malpedia_key)
            SELECT %s, %s, %s
            WHERE NOT EXISTS (
                SELECT 1 FROM dim_malware_family WHERE canonical_name = %s
            )
            """,
            (rec.malware_canonical, rec.malware_printable, rec.malpedia_key, rec.malware_canonical),
        )

        sr_row = conn.execute(
            """
            INSERT INTO stg_source_indicator_record (
                source_id, external_record_id, indicator_id, threat_category_id,
                malware_family_id, confidence_level, tags,
                source_reported_at_utc, source_last_seen_utc, source_reference_url,
                last_collected_at_utc
            )
            SELECT
                s.source_id, %s, %s, tc.threat_category_id, mf.malware_family_id,
                %s, %s, %s, %s, %s, %s
            FROM dim_source s
            CROSS JOIN dim_threat_category tc
            CROSS JOIN dim_malware_family mf
            WHERE s.source_code = %s
              AND tc.category_code = %s
              AND mf.canonical_name = %s
            ON CONFLICT (source_id, external_record_id) DO UPDATE SET
                confidence_level = COALESCE(EXCLUDED.confidence_level, stg_source_indicator_record.confidence_level),
                tags = EXCLUDED.tags,
                source_last_seen_utc = COALESCE(EXCLUDED.source_last_seen_utc, stg_source_indicator_record.source_last_seen_utc),
                last_collected_at_utc = EXCLUDED.last_collected_at_utc
            RETURNING source_record_id, (xmax = 0) AS is_insert
            """,
            (
                rec.external_record_id,
                indicator_id,
                rec.confidence_level,
                rec.tags,
                rec.source_reported_at_utc,
                rec.source_last_seen_utc,
                rec.source_reference_url,
                observed_at_utc,
                rec.source_code,
                rec.threat_category,
                rec.malware_canonical,
            ),
        ).fetchone()
        source_record_id = int(sr_row[0])
        if sr_row[1]:
            inserted += 1
        else:
            updated += 1

        conn.execute(
            """
            INSERT INTO fact_indicator_observation (
                run_id, source_record_id, indicator_id, date_key, observed_at_utc
            )
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (run_id, source_record_id) DO NOTHING
            """,
            (run_id, source_record_id, indicator_id, date_key, observed_at_utc),
        )

        if rec.source_code == "urlhaus" or rec.url_status != "unknown":
            conn.execute(
                """
                INSERT INTO fact_indicator_status_snapshot (
                    run_id, source_record_id, indicator_id, date_key, url_status, captured_at_utc
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (run_id, source_record_id) DO NOTHING
                """,
                (run_id, source_record_id, indicator_id, date_key, rec.url_status, observed_at_utc),
            )

    return inserted, updated


def _resolve_geo_id(
    conn: psycopg.Connection[Any],
    ip_address: str | None,
    geo_enricher: OptionalGeoIP2Enricher | None,
) -> int | None:
    if not ip_address or geo_enricher is None or not geo_enricher.is_available:
        row = conn.execute("SELECT geo_asn_id FROM dim_geo_asn WHERE is_unknown = TRUE LIMIT 1").fetchone()
        return int(row[0]) if row else None

    geo = geo_enricher.lookup(ip_address)
    row = conn.execute(
        """
        INSERT INTO dim_geo_asn (
            ip_address, is_unknown, country_iso, country_name, city_name,
            latitude, longitude, asn_number, asn_org, geo_source, db_version, resolved_at_utc
        )
        VALUES (%s::inet, FALSE, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
        ON CONFLICT (ip_address) DO UPDATE SET
            country_iso = EXCLUDED.country_iso,
            country_name = EXCLUDED.country_name,
            city_name = EXCLUDED.city_name,
            asn_number = EXCLUDED.asn_number,
            asn_org = EXCLUDED.asn_org,
            resolved_at_utc = NOW()
        RETURNING geo_asn_id
        """,
        (
            geo.ip_address,
            geo.country_iso,
            geo.country_name,
            geo.city_name,
            geo.latitude,
            geo.longitude,
            geo.asn_number,
            geo.asn_org,
            geo.geo_source,
            geo.db_version,
        ),
    ).fetchone()
    return int(row[0]) if row else None
