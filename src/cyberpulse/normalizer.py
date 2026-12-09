"""Indicator normalization, classification, defanging, and UTC timestamp helpers.

Attribution:
    Timestamp parsing helpers (`parse_utc_datetime`, `parse_iso_utc`) are adapted
    from `frangelbarrera/aegistrace-threat-intelligence` (MIT License, commit f9640f9,
    `aegistrace/collectors.py`).
    Indicator classification fixes the AegisTrace `DOMAIN_RE` false-positive bug where
    executable/archive filenames (e.g. `payload.exe`) in URLs were misclassified as domains.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_RE = re.compile(r"^(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,24}$")

# File extensions that must never be misclassified as domain TLDs
NON_DOMAIN_EXTENSIONS = frozenset({
    "exe", "dll", "sys", "bin", "elf", "apk", "msi", "bat", "ps1", "vbs",
    "js", "jar", "py", "sh", "php", "asp", "aspx", "jsp", "html", "htm",
    "zip", "rar", "7z", "tar", "gz", "xz", "iso", "img", "pdf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "json", "xml",
})


def parse_utc_datetime(value: str | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> datetime | None:
    """Parse a UTC timestamp string, returning None if missing or unparseable."""
    if not value:
        return None
    cleaned = value.strip().removesuffix(" UTC").strip()
    try:
        dt = datetime.strptime(cleaned, fmt)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return parse_iso_utc(value)


def parse_iso_utc(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def defang_indicator(value: str, ioc_type: str) -> str:
    """Defang URLs, domains, and IPs so they are never accidentally clickable."""
    if ioc_type == "url":
        return (
            value.replace("https://", "hxxps://")
            .replace("http://", "hxxp://")
            .replace(".", "[.]")
        )
    if ioc_type in {"domain", "ip", "ip_port"}:
        return value.replace(".", "[.]")
    return value


def extract_ip_from_indicator(value: str, ioc_type: str) -> str | None:
    """Extract an IPv4/IPv6 address for optional GeoIP2 infrastructure lookup."""
    candidate = value
    if ioc_type == "url":
        parsed = urlparse(value)
        candidate = parsed.hostname or ""
    elif ioc_type == "ip_port":
        if value.startswith("[") and "]:" in value:
            candidate = value[1:].split("]:", 1)[0]
        elif value.count(":") == 1:
            candidate = value.split(":", 1)[0]

    try:
        ip_obj = ipaddress.ip_address(candidate)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return None
        return str(ip_obj)
    except ValueError:
        return None


def classify_indicator(raw_value: str, hinted_type: str | None = None) -> tuple[str, str]:
    """Classify and normalize an indicator into (ioc_type, normalized_value)."""
    val = raw_value.strip()
    if not val:
        raise ValueError("Empty indicator value")

    if hinted_type:
        hint = hinted_type.strip().lower()
        if hint in {"sha256", "sha256_hash"} and SHA256_RE.match(val):
            return "sha256", val.lower()
        if hint in {"md5", "md5_hash"} and MD5_RE.match(val):
            return "md5", val.lower()
        if hint in {"sha1", "sha1_hash"} and SHA1_RE.match(val):
            return "sha1", val.lower()
        if hint in {"ip:port", "ip_port"}:
            return "ip_port", val
        if hint == "url" or val.lower().startswith(("http://", "https://")):
            return "url", val
        if hint == "domain" and is_valid_domain(val):
            return "domain", val.lower().rstrip(".")

    if val.lower().startswith(("http://", "https://")):
        return "url", val
    if SHA256_RE.match(val):
        return "sha256", val.lower()
    if SHA1_RE.match(val):
        return "sha1", val.lower()
    if MD5_RE.match(val):
        return "md5", val.lower()

    try:
        ipaddress.ip_address(val)
        return "ip", val
    except ValueError:
        pass

    if ":" in val and extract_ip_from_indicator(val, "ip_port"):
        return "ip_port", val

    if is_valid_domain(val):
        return "domain", val.lower().rstrip(".")

    raise ValueError(f"Unrecognized or invalid indicator format: {val!r}")


def is_valid_domain(value: str) -> bool:
    """Return True if value looks like a real domain and not a filename."""
    cleaned = value.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(cleaned):
        return False
    tld = cleaned.rsplit(".", 1)[-1]
    return tld not in NON_DOMAIN_EXTENSIONS
