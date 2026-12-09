"""Pydantic data contracts for CyberPulse threat feeds and normalized records."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, Field


class KevVulnerability(BaseModel):
    """Validated CISA Known Exploited Vulnerability (CVE) record."""

    cve_id: str = Field(min_length=9)
    vendor_project: str = "Unknown"
    product: str = "Unknown"
    vulnerability_name: str = "Unknown"
    date_added: date
    due_date: date | None = None
    known_ransomware_campaign_use: str = "Unknown"
    short_description: str | None = None
    required_action: str | None = None
    cwes: list[str] = Field(default_factory=list)


class NormalizedIndicatorRecord(BaseModel):
    """Validated, normalized, source-attributed threat indicator record."""

    source_code: Literal["urlhaus", "threatfox"]
    external_record_id: str = Field(min_length=1)
    indicator_type: Literal["url", "domain", "ip", "ip_port", "sha256", "md5", "sha1"]
    normalized_value: str = Field(min_length=1)
    defanged_value: str = Field(min_length=1)
    ip_for_geo: str | None = None
    threat_category: str = "unknown"
    malware_canonical: str = "unknown"
    malware_printable: str = "Unknown"
    malpedia_key: str | None = None
    confidence_level: int | None = Field(default=None, ge=0, le=100)
    url_status: Literal["online", "offline", "unknown"] = "unknown"
    tags: list[str] = Field(default_factory=list)
    source_reported_at_utc: datetime | None = None
    source_last_seen_utc: datetime | None = None
    source_reference_url: str | None = None


class CollectionRunResult(BaseModel):
    """Outcome summary for one collector execution."""

    source_code: Literal["cisa_kev", "urlhaus", "threatfox"]
    started_at_utc: datetime
    finished_at_utc: datetime
    status: Literal["success", "partial", "failed"]
    records_received: int = 0
    records_inserted: int = 0
    records_updated: int = 0
    records_rejected: int = 0
    duration_ms: int = 0
    error_message: str | None = None
