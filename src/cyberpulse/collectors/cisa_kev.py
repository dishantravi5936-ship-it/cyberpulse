"""CISA Known Exploited Vulnerabilities (KEV) collector."""

from __future__ import annotations

import logging
from datetime import date
from typing import Any

import httpx
from pydantic import ValidationError

from ..models import KevVulnerability
from .base import request_with_retry

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_kev_payload(payload: dict[str, Any]) -> tuple[list[KevVulnerability], int]:
    """Validate and deduplicate CISA KEV vulnerabilities by cveID."""
    raw_items = payload.get("vulnerabilities")
    if not isinstance(raw_items, list):
        raise ValueError("Invalid CISA KEV payload: 'vulnerabilities' list missing")

    dedup: dict[str, KevVulnerability] = {}
    rejected = 0

    for item in raw_items:
        if not isinstance(item, dict):
            rejected += 1
            continue
        try:
            due_raw = item.get("dueDate")
            due_date = date.fromisoformat(due_raw) if due_raw else None
            vuln = KevVulnerability(
                cve_id=str(item["cveID"]).strip().upper(),
                vendor_project=str(item.get("vendorProject") or "Unknown").strip(),
                product=str(item.get("product") or "Unknown").strip(),
                vulnerability_name=str(item.get("vulnerabilityName") or "Unknown").strip(),
                date_added=date.fromisoformat(str(item["dateAdded"])),
                due_date=due_date,
                known_ransomware_campaign_use=str(item.get("knownRansomwareCampaignUse") or "Unknown").strip(),
                short_description=item.get("shortDescription"),
                required_action=item.get("requiredAction"),
                cwes=[str(c) for c in (item.get("cwes") or []) if c],
            )
            dedup[vuln.cve_id] = vuln
        except (KeyError, ValueError, ValidationError) as exc:
            rejected += 1
            logger.debug("Rejected KEV item: %s", exc)

    return list(dedup.values()), rejected


def fetch_cisa_kev(
    *,
    timeout_seconds: float = 15.0,
    max_retries: int = 3,
    client: httpx.Client | None = None,
) -> tuple[list[KevVulnerability], int, int]:
    """Fetch and parse CISA KEV catalog. Returns (records, raw_count, rejected_count)."""
    owns_client = client is None
    active_client = client or httpx.Client(timeout=timeout_seconds, headers={"User-Agent": "CyberPulse/0.2"})
    try:
        resp = request_with_retry(active_client, "GET", CISA_KEV_URL, max_retries=max_retries)
        payload = resp.json()
        raw_count = len(payload.get("vulnerabilities") or [])
        records, rejected = parse_kev_payload(payload)
        return records, raw_count, rejected
    finally:
        if owns_client:
            active_client.close()
