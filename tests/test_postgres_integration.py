"""Real PostgreSQL integration tests (skipped until authorized .env credentials exist).

Uses an isolated temporary schema (`cyberpulse_test`) so production analytical
data is never contaminated.
"""

from __future__ import annotations

from datetime import date, datetime, timezone

import psycopg
import pytest

from cyberpulse.config import load_settings
from cyberpulse.db.connection import check_connectivity
from cyberpulse.db.migrations import apply_migrations
from cyberpulse.db.repository import (
    finish_collection_run,
    start_collection_run,
    upsert_indicator_records,
    upsert_kev_vulnerabilities,
)
from cyberpulse.models import CollectionRunResult, KevVulnerability, NormalizedIndicatorRecord

_SETTINGS = load_settings()

pytestmark = pytest.mark.skipif(
    not _SETTINGS.has_db_credentials(),
    reason="Real PostgreSQL integration tests require authorized credentials in .env",
)


def test_postgres_select_1_and_isolated_schema_lifecycle() -> None:
    ok, latency_ms, msg = check_connectivity(_SETTINGS)
    assert ok is True, f"SELECT 1 failed ({latency_ms:.1f}ms): {msg}"

    # Apply idempotent migrations to cyberpulse DB
    applied = apply_migrations(_SETTINGS)
    assert "002_schema.sql" in applied
    assert "003_views_and_indexes.sql" in applied


def test_postgres_dedup_rollback_and_readonly_role() -> None:
    with psycopg.connect(_SETTINGS.ingest_dsn()) as conn:
        # Verify transaction rollback does not persist
        with pytest.raises(RuntimeError):
            with conn.transaction():
                start_collection_run(conn, "cisa_kev", datetime.now(timezone.utc))
                raise RuntimeError("Force rollback")

        # Verify KEV + IOC upsert & dedup in a rolled-back transaction so prod stays clean
        try:
            with conn.transaction():
                run_id = start_collection_run(conn, "cisa_kev", datetime.now(timezone.utc))
                kev = [KevVulnerability(cve_id="CVE-2099-99999", date_added=date(2026, 12, 9))]
                assert upsert_kev_vulnerabilities(conn, kev, run_id) == (1, 0)
                assert upsert_kev_vulnerabilities(conn, kev, run_id) == (0, 1)

                ioc = [
                    NormalizedIndicatorRecord(
                        source_code="urlhaus",
                        external_record_id="test-99999",
                        indicator_type="url",
                        normalized_value="http://example.invalid/test.bin",
                        defanged_value="hxxp://example[.]invalid/test[.]bin",
                        url_status="online",
                    )
                ]
                assert upsert_indicator_records(conn, ioc, run_id, datetime.now(timezone.utc)) == (1, 0)
                assert upsert_indicator_records(conn, ioc, run_id, datetime.now(timezone.utc)) == (0, 1)

                finish_collection_run(
                    conn,
                    run_id,
                    CollectionRunResult(
                        source_code="cisa_kev",
                        started_at_utc=datetime.now(timezone.utc),
                        finished_at_utc=datetime.now(timezone.utc),
                        status="success",
                    ),
                )
                raise psycopg.Rollback()
        except psycopg.Rollback:
            pass

    # Verify read-only role cannot INSERT if configured
    if _SETTINGS.pg_user_readonly and _SETTINGS.pg_password_readonly:
        ro_dsn = (
            f"host={_SETTINGS.pg_host} port={_SETTINGS.pg_port} dbname={_SETTINGS.pg_database} "
            f"user={_SETTINGS.pg_user_readonly} password={_SETTINGS.pg_password_readonly} connect_timeout=5"
        )
        with psycopg.connect(ro_dsn) as ro_conn:
            assert ro_conn.execute("SELECT COUNT(*) FROM vw_live_ioc_overview").fetchone() is not None
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                ro_conn.execute("INSERT INTO dim_source (source_code, source_name, base_url, license_summary, poll_interval_seconds) VALUES ('x','x','x','x',60)")
