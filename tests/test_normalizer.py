"""Tests for indicator classification, defanging, and UTC timestamp normalization."""

from __future__ import annotations

from datetime import timezone

import pytest

from cyberpulse.normalizer import (
    classify_indicator,
    defang_indicator,
    extract_ip_from_indicator,
    is_valid_domain,
    parse_iso_utc,
    parse_utc_datetime,
)


def test_executable_filenames_not_classified_as_domains() -> None:
    assert is_valid_domain("payload.exe") is False
    assert is_valid_domain("dropper.dll") is False
    assert is_valid_domain("archive.zip") is False
    assert is_valid_domain("malicious.example.invalid") is True


def test_classify_indicator_types() -> None:
    assert classify_indicator("https://example.invalid/bad.exe") == ("url", "https://example.invalid/bad.exe")
    assert classify_indicator("EXAMPLE.INVALID.", hinted_type="domain") == ("domain", "example.invalid")
    assert classify_indicator("198.51.100.42:8080", hinted_type="ip:port") == ("ip_port", "198.51.100.42:8080")
    assert classify_indicator("A" * 64, hinted_type="sha256_hash") == ("sha256", "a" * 64)
    assert classify_indicator("198.51.100.42") == ("ip", "198.51.100.42")

    with pytest.raises(ValueError):
        classify_indicator("payload.exe", hinted_type="domain")


def test_defang_indicator() -> None:
    assert defang_indicator("https://example.invalid/a.exe", "url") == "hxxps://example[.]invalid/a[.]exe"
    assert defang_indicator("198.51.100.42", "ip") == "198[.]51[.]100[.]42"


def test_extract_ip_skips_private_and_extracts_public() -> None:
    assert extract_ip_from_indicator("192.168.1.10", "ip") is None
    assert extract_ip_from_indicator("198.51.100.42", "ip") is None  # RFC 5737 TEST-NET-2
    assert extract_ip_from_indicator("93.184.216.34:443", "ip_port") == "93.184.216.34"
    assert extract_ip_from_indicator("http://93.184.216.34/bin", "url") == "93.184.216.34"


def test_timestamp_normalization_utc() -> None:
    dt1 = parse_utc_datetime("2026-12-08 14:30:00 UTC")
    assert dt1 is not None and dt1.tzinfo == timezone.utc and dt1.hour == 14
    dt2 = parse_iso_utc("2026-12-07T17:52:49Z")
    assert dt2 is not None and dt2.tzinfo == timezone.utc and dt2.day == 7
    assert parse_utc_datetime(None) is None
