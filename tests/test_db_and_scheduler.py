"""Tests for DB persistence, repeated ingestion, rollback, scheduler, and GeoIP2."""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any

import pytest

from cyberpulse.config import load_settings
from cyberpulse.db.repository import (
    finish_collection_run,
    start_collection_run,
    upsert_indicator_records,
    upsert_kev_vulnerabilities,
)
from cyberpulse.enrichment.geoip import OptionalGeoIP2Enricher
from cyberpulse.models import CollectionRunResult, KevVulnerability, NormalizedIndicatorRecord
from cyberpulse.scheduler import build_scheduler, run_source_once


class _FakeResult:
    def __init__(self, row: tuple[Any, ...] | None) -> None:
        self._row = row

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._row


class _FakeTransaction:
    def __init__(self, conn: _FakeConnection) -> None:
        self._conn = conn

    def __enter__(self) -> _FakeTransaction:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self._conn.rolled_back = True
        else:
            self._conn.committed += 1


class _FakeConnection:
    def __init__(self) -> None:
        self.queries: list[str] = []
        self.seen_cves: set[str] = set()
        self.seen_ext: set[str] = set()
        self.committed = 0
        self.rolled_back = False

    def __enter__(self) -> _FakeConnection:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        pass

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeResult:
        self.queries.append(sql)
        if "INSERT INTO etl_collection_run" in sql:
            return _FakeResult((42,))
        if "SELECT source_id FROM dim_source" in sql:
            return _FakeResult((1,))
        if "INSERT INTO dim_exploited_vulnerability" in sql:
            cve = params[0]
            is_new = cve not in self.seen_cves
            self.seen_cves.add(cve)
            return _FakeResult((is_new,))
        if "SELECT geo_asn_id FROM dim_geo_asn" in sql:
            return _FakeResult((1,))
        if "INSERT INTO dim_indicator" in sql:
            return _FakeResult((100,))
        if "INSERT INTO stg_source_indicator_record" in sql:
            ext_id = params[0]
            is_new = ext_id not in self.seen_ext
            self.seen_ext.add(ext_id)
            return _FakeResult((200, is_new))
        return _FakeResult(None)


def test_repeated_ingestion_and_run_logging() -> None:
    conn = _FakeConnection()
    run_id = start_collection_run(conn, "cisa_kev", datetime.now(timezone.utc))
    assert run_id == 42

    kev = [
        KevVulnerability(
            cve_id="CVE-2026-0001",
            date_added=date(2026, 12, 1),
        )
    ]
    ins1, upd1 = upsert_kev_vulnerabilities(conn, kev, run_id)
    ins2, upd2 = upsert_kev_vulnerabilities(conn, kev, run_id)
    assert (ins1, upd1) == (1, 0)
    assert (ins2, upd2) == (0, 1)

    ioc = [
        NormalizedIndicatorRecord(
            source_code="urlhaus",
            external_record_id="555",
            indicator_type="url",
            normalized_value="http://198.51.100.9/a.bin",
            defanged_value="hxxp://198[.]51[.]100[.]9/a[.]bin",
            url_status="online",
        )
    ]
    i_ins1, i_upd1 = upsert_indicator_records(conn, ioc, run_id, datetime.now(timezone.utc))
    i_ins2, i_upd2 = upsert_indicator_records(conn, ioc, run_id, datetime.now(timezone.utc))
    assert (i_ins1, i_upd1) == (1, 0)
    assert (i_ins2, i_upd2) == (0, 1)

    finish_collection_run(
        conn,
        run_id,
        CollectionRunResult(
            source_code="urlhaus",
            started_at_utc=datetime.now(timezone.utc),
            finished_at_utc=datetime.now(timezone.utc),
            status="success",
            records_received=0,
        ),
    )
    assert any("UPDATE etl_collection_run" in q for q in conn.queries)


def test_transaction_rollback_on_error() -> None:
    conn = _FakeConnection()
    with pytest.raises(RuntimeError):
        with conn.transaction():
            raise RuntimeError("simulated DB failure")
    assert conn.rolled_back is True


def test_scheduler_registers_independent_jobs() -> None:
    settings = load_settings()
    sched = build_scheduler(settings)
    jobs = {j.id: j for j in sched.get_jobs()}
    assert set(jobs.keys()) == {"collect_urlhaus", "collect_threatfox", "collect_cisa_kev"}
    assert all(j.max_instances == 1 and j.coalesce is True for j in jobs.values())


def test_run_source_once_records_failed_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    fake_conn = _FakeConnection()
    monkeypatch.setattr("cyberpulse.scheduler.get_connection", lambda _s: fake_conn)
    settings = replace(load_settings(), abusech_auth_key="")
    res = run_source_once("urlhaus", settings)
    assert res.status == "failed"
    assert "ABUSECH_AUTH_KEY" in (res.error_message or "")


def test_optional_geoip2_degrades_gracefully() -> None:
    enricher = OptionalGeoIP2Enricher("", "")
    assert enricher.is_available is False
    geo = enricher.lookup("198.51.100.42")
    assert geo.country_iso == "XX"
    assert geo.country_name == "Unknown"
