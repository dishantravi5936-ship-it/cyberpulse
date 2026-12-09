"""Pipeline orchestrator and APScheduler runner for CyberPulse."""

from __future__ import annotations

import logging
import signal
import time
from datetime import datetime, timezone

from apscheduler.schedulers.blocking import BlockingScheduler

from .collectors.base import CollectorAuthError, CollectorHttpError
from .collectors.cisa_kev import fetch_cisa_kev
from .collectors.threatfox import fetch_threatfox
from .collectors.urlhaus import fetch_urlhaus
from .config import Settings
from .db.connection import get_connection
from .db.repository import (
    finish_collection_run,
    start_collection_run,
    upsert_indicator_records,
    upsert_kev_vulnerabilities,
)
from .enrichment.geoip import OptionalGeoIP2Enricher
from .models import CollectionRunResult

logger = logging.getLogger(__name__)


def run_source_once(source_code: str, settings: Settings) -> CollectionRunResult:
    """Execute one collection + persistence cycle for a single source."""
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    geo_enricher = OptionalGeoIP2Enricher(
        settings.geoip2_city_db_path,
        settings.geoip2_asn_db_path,
        settings.geoip2_db_version,
    )

    try:
        with get_connection(settings) as conn:
            with conn.transaction():
                run_id = start_collection_run(conn, source_code, started)

            try:
                if source_code == "cisa_kev":
                    kev_records, raw_count, rejected = fetch_cisa_kev(
                        timeout_seconds=settings.http_timeout_seconds,
                        max_retries=settings.max_retries,
                    )
                    with conn.transaction():
                        inserted, updated = upsert_kev_vulnerabilities(conn, kev_records, run_id)
                elif source_code == "urlhaus":
                    ioc_records, raw_count, rejected = fetch_urlhaus(
                        settings.abusech_auth_key,
                        timeout_seconds=settings.http_timeout_seconds,
                        max_retries=settings.max_retries,
                    )
                    with conn.transaction():
                        inserted, updated = upsert_indicator_records(
                            conn, ioc_records, run_id, started, geo_enricher
                        )
                elif source_code == "threatfox":
                    ioc_records, raw_count, rejected = fetch_threatfox(
                        settings.abusech_auth_key,
                        timeout_seconds=settings.http_timeout_seconds,
                        max_retries=settings.max_retries,
                    )
                    with conn.transaction():
                        inserted, updated = upsert_indicator_records(
                            conn, ioc_records, run_id, started, geo_enricher
                        )
                else:
                    raise ValueError(f"Unsupported source: {source_code!r}")

                finished = datetime.now(timezone.utc)
                result = CollectionRunResult(
                    source_code=source_code,  # type: ignore[arg-type]
                    started_at_utc=started,
                    finished_at_utc=finished,
                    status="partial" if rejected > 0 else "success",
                    records_received=raw_count,
                    records_inserted=inserted,
                    records_updated=updated,
                    records_rejected=rejected,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                )
                with conn.transaction():
                    finish_collection_run(conn, run_id, result)
                return result

            except (CollectorAuthError, CollectorHttpError, ValueError) as exc:
                finished = datetime.now(timezone.utc)
                result = CollectionRunResult(
                    source_code=source_code,  # type: ignore[arg-type]
                    started_at_utc=started,
                    finished_at_utc=finished,
                    status="failed",
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                    error_message=str(exc)[:500],
                )
                with conn.transaction():
                    finish_collection_run(conn, run_id, result)
                return result
    finally:
        geo_enricher.close()


def build_scheduler(settings: Settings) -> BlockingScheduler:
    """Create an APScheduler BlockingScheduler with duplicate-job prevention."""
    scheduler = BlockingScheduler(timezone=timezone.utc)
    scheduler.add_job(
        run_source_once,
        "interval",
        minutes=max(settings.urlhaus_interval_minutes, 5),
        args=["urlhaus", settings],
        id="collect_urlhaus",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        run_source_once,
        "interval",
        minutes=max(settings.threatfox_interval_minutes, 5),
        args=["threatfox", settings],
        id="collect_threatfox",
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        run_source_once,
        "interval",
        hours=max(settings.cisa_kev_interval_hours, 1),
        args=["cisa_kev", settings],
        id="collect_cisa_kev",
        max_instances=1,
        coalesce=True,
    )
    return scheduler


def start_scheduler(settings: Settings) -> None:
    """Start the blocking scheduler with graceful SIGINT/SIGTERM shutdown."""
    scheduler = build_scheduler(settings)

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %s; shutting down scheduler...", signum)
        scheduler.shutdown(wait=False)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    scheduler.start()
