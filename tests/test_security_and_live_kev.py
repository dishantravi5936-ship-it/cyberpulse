"""Tests for credential protection, .gitignore hygiene, and live CISA KEV API."""

from __future__ import annotations

from pathlib import Path

from cyberpulse.collectors.cisa_kev import fetch_cisa_kev
from cyberpulse.config import Settings


def test_settings_redacts_secrets() -> None:
    s = Settings(
        pg_host="localhost",
        pg_port=5432,
        pg_database="cyberpulse",
        pg_user_ingest="cyberpulse_ingest",
        pg_password_ingest="super_secret_pg_pass",
        pg_user_readonly="cyberpulse_reader",
        pg_password_readonly="super_secret_ro_pass",
        abusech_auth_key="super_secret_abusech_key",
        geoip2_city_db_path="",
        geoip2_asn_db_path="",
        geoip2_db_version="unknown",
        http_timeout_seconds=15.0,
        max_retries=3,
        urlhaus_interval_minutes=5,
        threatfox_interval_minutes=15,
        cisa_kev_interval_hours=6,
    )
    rendered = repr(s)
    assert "super_secret_pg_pass" not in rendered
    assert "super_secret_ro_pass" not in rendered
    assert "super_secret_abusech_key" not in rendered


def test_gitignore_protects_sensitive_artifacts() -> None:
    gitignore = Path(__file__).resolve().parents[1] / ".gitignore"
    text = gitignore.read_text(encoding="utf-8")
    for required in (".env", ".venv/", "upstream/", "sandbox/", "*.mmdb", "cache.abf", "localSettings.json"):
        assert required in text


def test_live_cisa_kev_catalog_fetch() -> None:
    records, raw_count, rejected = fetch_cisa_kev(timeout_seconds=15.0, max_retries=1)
    assert raw_count > 1000
    assert len(records) == raw_count - rejected
    assert rejected == 0
    assert records[0].cve_id.startswith("CVE-")
