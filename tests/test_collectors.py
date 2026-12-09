"""Tests for collectors: auth, validation, missing/invalid records, retries, and 429."""

from __future__ import annotations

import httpx
import pytest

from cyberpulse.collectors.base import CollectorAuthError, CollectorHttpError, request_with_retry
from cyberpulse.collectors.cisa_kev import parse_kev_payload
from cyberpulse.collectors.threatfox import fetch_threatfox, parse_threatfox_payload
from cyberpulse.collectors.urlhaus import fetch_urlhaus, parse_urlhaus_payload


def test_missing_auth_key_rejected() -> None:
    with pytest.raises(CollectorAuthError):
        fetch_urlhaus("CHANGE_ME_ABUSECH_AUTH_KEY")
    with pytest.raises(CollectorAuthError):
        fetch_threatfox("")


def test_kev_dedup_and_invalid_record_counting() -> None:
    payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-0001",
                "vendorProject": "Acme",
                "product": "Gateway",
                "vulnerabilityName": "Test Vuln",
                "dateAdded": "2026-12-01",
                "dueDate": "2026-12-21",
                "knownRansomwareCampaignUse": "Known",
                "cwes": ["CWE-79"],
            },
            {
                "cveID": "cve-2026-0001",  # duplicate after upper-casing
                "dateAdded": "2026-12-01",
            },
            {
                "cveID": "BAD",  # too short / missing dateAdded -> rejected
            },
        ]
    }
    records, rejected = parse_kev_payload(payload)
    assert len(records) == 1
    assert records[0].cve_id == "CVE-2026-0001"
    assert rejected == 1


def test_urlhaus_payload_validation_and_missing_fields() -> None:
    payload = {
        "query_status": "ok",
        "urls": [
            {
                "id": "101",
                "url": "http://93.184.216.34/drop.exe",
                "url_status": "online",
                "date_added": "2026-12-08 10:00:00 UTC",
                "threat": "malware_download",
                "tags": ["Mozi"],
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/101/",
            },
            {"id": "102"},  # missing 'url' -> rejected
        ],
    }
    records, rejected = parse_urlhaus_payload(payload)
    assert len(records) == 1
    assert rejected == 1
    assert records[0].defanged_value == "hxxp://93[.]184[.]216[.]34/drop[.]exe"
    assert records[0].url_status == "online"
    assert records[0].ip_for_geo == "93.184.216.34"


def test_threatfox_payload_validation_and_provenance() -> None:
    payload = {
        "query_status": "ok",
        "data": [
            {
                "id": "999",
                "ioc": "bad-c2.example.invalid",
                "ioc_type": "domain",
                "threat_type": "botnet_cc",
                "malware": "win.lumma",
                "malware_printable": "Lumma",
                "confidence_level": 90,
                "first_seen": "2026-12-07 01:00:00 UTC",
                "last_seen": None,
                "tags": ["stealer"],
            }
        ],
    }
    records, rejected = parse_threatfox_payload(payload)
    assert len(records) == 1
    assert rejected == 0
    assert records[0].confidence_level == 90
    assert records[0].malware_printable == "Lumma"
    assert records[0].source_reported_at_utc is not None
    assert records[0].source_last_seen_utc is None


def test_retry_on_429_and_timeout_handling() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    resp = request_with_retry(client, "GET", "https://example.invalid/api", max_retries=2, base_backoff_seconds=0.01)
    assert resp.status_code == 200
    assert calls["n"] == 2

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    t_client = httpx.Client(transport=httpx.MockTransport(timeout_handler))
    with pytest.raises(CollectorHttpError):
        request_with_retry(t_client, "GET", "https://example.invalid/api", max_retries=1, base_backoff_seconds=0.01)
