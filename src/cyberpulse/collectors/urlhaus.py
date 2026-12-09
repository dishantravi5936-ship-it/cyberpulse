"""abuse.ch URLhaus collector using the official authenticated v1 API."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from pydantic import ValidationError

from ..models import NormalizedIndicatorRecord
from ..normalizer import classify_indicator, defang_indicator, extract_ip_from_indicator, parse_utc_datetime
from .base import CollectorAuthError, request_with_retry

logger = logging.getLogger(__name__)

URLHAUS_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/"


def parse_urlhaus_payload(payload: dict[str, Any]) -> tuple[list[NormalizedIndicatorRecord], int]:
    """Validate and normalize URLhaus v1 recent URLs JSON response."""
    if payload.get("query_status") not in ("ok", "no_results", None):
        raise ValueError(f"URLhaus query_status error: {payload.get('query_status')}")

    raw_urls = payload.get("urls") or []
    records: list[NormalizedIndicatorRecord] = []
    rejected = 0

    for item in raw_urls:
        if not isinstance(item, dict):
            rejected += 1
            continue
        try:
            ext_id = str(item["id"]).strip()
            raw_url = str(item["url"]).strip()
            ioc_type, norm_val = classify_indicator(raw_url, hinted_type="url")
            status_raw = str(item.get("url_status") or "unknown").strip().lower()
            url_status = status_raw if status_raw in ("online", "offline") else "unknown"
            tags = [str(t).strip() for t in (item.get("tags") or []) if t]
            threat_cat = str(item.get("threat") or "malware_download").strip().lower()
            malware_name = tags[0] if tags else "Unknown"

            records.append(
                NormalizedIndicatorRecord(
                    source_code="urlhaus",
                    external_record_id=ext_id,
                    indicator_type=ioc_type,  # type: ignore[arg-type]
                    normalized_value=norm_val,
                    defanged_value=defang_indicator(norm_val, ioc_type),
                    ip_for_geo=extract_ip_from_indicator(norm_val, ioc_type),
                    threat_category=threat_cat,
                    malware_canonical=malware_name.lower(),
                    malware_printable=malware_name,
                    url_status=url_status,  # type: ignore[arg-type]
                    tags=tags,
                    source_reported_at_utc=parse_utc_datetime(item.get("date_added")),
                    source_last_seen_utc=parse_utc_datetime(item.get("last_online")),
                    source_reference_url=item.get("urlhaus_reference"),
                )
            )
        except (KeyError, ValueError, ValidationError) as exc:
            rejected += 1
            logger.debug("Rejected URLhaus record: %s", exc)

    return records, rejected


def fetch_urlhaus(
    auth_key: str,
    *,
    timeout_seconds: float = 15.0,
    max_retries: int = 3,
    client: httpx.Client | None = None,
) -> tuple[list[NormalizedIndicatorRecord], int, int]:
    """Fetch recent URLs from URLhaus v1 API using Auth-Key header."""
    if not auth_key or auth_key.startswith("CHANGE_ME"):
        raise CollectorAuthError("ABUSECH_AUTH_KEY is not configured for URLhaus.")

    owns_client = client is None
    active_client = client or httpx.Client(timeout=timeout_seconds, headers={"User-Agent": "CyberPulse/0.2"})
    try:
        resp = request_with_retry(
            active_client,
            "GET",
            URLHAUS_RECENT_URL,
            headers={"Auth-Key": auth_key},
            max_retries=max_retries,
        )
        payload = resp.json()
        raw_count = len(payload.get("urls") or [])
        records, rejected = parse_urlhaus_payload(payload)
        return records, raw_count, rejected
    finally:
        if owns_client:
            active_client.close()
