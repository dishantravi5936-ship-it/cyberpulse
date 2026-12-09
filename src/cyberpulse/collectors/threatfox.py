"""abuse.ch ThreatFox collector using the official authenticated v1 API."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from pydantic import ValidationError

from ..models import NormalizedIndicatorRecord
from ..normalizer import classify_indicator, defang_indicator, extract_ip_from_indicator, parse_utc_datetime
from .base import CollectorAuthError, request_with_retry

logger = logging.getLogger(__name__)

THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"


def parse_threatfox_payload(payload: dict[str, Any]) -> tuple[list[NormalizedIndicatorRecord], int]:
    """Validate and normalize ThreatFox get_iocs JSON response."""
    status = payload.get("query_status")
    if status == "no_result":
        return [], 0
    if status not in ("ok", None):
        raise ValueError(f"ThreatFox query_status error: {status}")

    raw_iocs = payload.get("data") or []
    records: list[NormalizedIndicatorRecord] = []
    rejected = 0

    for item in raw_iocs:
        if not isinstance(item, dict):
            rejected += 1
            continue
        try:
            ext_id = str(item["id"]).strip()
            raw_ioc = str(item["ioc"]).strip()
            ioc_type, norm_val = classify_indicator(raw_ioc, hinted_type=item.get("ioc_type"))
            malware_printable = str(item.get("malware_printable") or "Unknown").strip()
            malpedia_key = item.get("malware")
            malware_canonical = str(malpedia_key or malware_printable).strip().lower() or "unknown"
            tags_raw = item.get("tags") or []
            tags = [str(t).strip() for t in tags_raw if t] if isinstance(tags_raw, list) else []
            confidence = item.get("confidence_level")

            records.append(
                NormalizedIndicatorRecord(
                    source_code="threatfox",
                    external_record_id=ext_id,
                    indicator_type=ioc_type,  # type: ignore[arg-type]
                    normalized_value=norm_val,
                    defanged_value=defang_indicator(norm_val, ioc_type),
                    ip_for_geo=extract_ip_from_indicator(norm_val, ioc_type),
                    threat_category=str(item.get("threat_type") or "unknown").strip().lower(),
                    malware_canonical=malware_canonical,
                    malware_printable=malware_printable,
                    malpedia_key=str(malpedia_key) if malpedia_key else None,
                    confidence_level=int(confidence) if confidence is not None else None,
                    url_status="unknown",
                    tags=tags,
                    source_reported_at_utc=parse_utc_datetime(item.get("first_seen")),
                    source_last_seen_utc=parse_utc_datetime(item.get("last_seen")),
                    source_reference_url=f"https://threatfox.abuse.ch/ioc/{ext_id}/",
                )
            )
        except (KeyError, ValueError, ValidationError) as exc:
            rejected += 1
            logger.debug("Rejected ThreatFox record: %s", exc)

    return records, rejected


def fetch_threatfox(
    auth_key: str,
    *,
    days: int = 1,
    timeout_seconds: float = 15.0,
    max_retries: int = 3,
    client: httpx.Client | None = None,
) -> tuple[list[NormalizedIndicatorRecord], int, int]:
    """Fetch recent IOCs from ThreatFox v1 API using Auth-Key header."""
    if not auth_key or auth_key.startswith("CHANGE_ME"):
        raise CollectorAuthError("ABUSECH_AUTH_KEY is not configured for ThreatFox.")

    owns_client = client is None
    active_client = client or httpx.Client(timeout=timeout_seconds, headers={"User-Agent": "CyberPulse/0.2"})
    try:
        resp = request_with_retry(
            active_client,
            "POST",
            THREATFOX_API_URL,
            headers={"Auth-Key": auth_key, "Content-Type": "application/json"},
            json_body={"query": "get_iocs", "days": days},
            max_retries=max_retries,
        )
        payload = resp.json()
        raw_count = len(payload.get("data") or [])
        records, rejected = parse_threatfox_payload(payload)
        return records, raw_count, rejected
    finally:
        if owns_client:
            active_client.close()
