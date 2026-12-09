"""Optional offline GeoIP2 enrichment for public IP indicators.

Uses `maxmind/GeoIP2-python` (Apache-2.0) with locally licensed MaxMind GeoLite2
`.mmdb` files. Never probes malicious infrastructure and never fabricates locations.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

import geoip2.database
import geoip2.errors

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GeoEnrichment:
    """Approximate infrastructure geography for an IP address."""

    ip_address: str
    country_iso: str = "XX"
    country_name: str = "Unknown"
    city_name: str = "Unknown"
    latitude: float | None = None
    longitude: float | None = None
    asn_number: int | None = None
    asn_org: str = "Unknown"
    geo_source: str = "unavailable"
    db_version: str = "unknown"


class OptionalGeoIP2Enricher:
    """Safe wrapper around GeoLite2 City/ASN readers that degrades gracefully."""

    def __init__(self, city_db_path: str = "", asn_db_path: str = "", db_version: str = "unknown") -> None:
        self._city_reader: geoip2.database.Reader | None = None
        self._asn_reader: geoip2.database.Reader | None = None
        self._db_version = db_version or "unknown"

        if city_db_path and Path(city_db_path).is_file():
            self._city_reader = geoip2.database.Reader(city_db_path)
        if asn_db_path and Path(asn_db_path).is_file():
            self._asn_reader = geoip2.database.Reader(asn_db_path)

    @property
    def is_available(self) -> bool:
        """Return True if at least one GeoLite2 .mmdb database is loaded."""
        return self._city_reader is not None or self._asn_reader is not None

    def lookup(self, ip_address: str) -> GeoEnrichment:
        """Look up approximate hosting geography; returns Unknown when unavailable."""
        if not self.is_available:
            return GeoEnrichment(ip_address=ip_address)

        country_iso = "XX"
        country_name = "Unknown"
        city_name = "Unknown"
        latitude: float | None = None
        longitude: float | None = None
        asn_number: int | None = None
        asn_org = "Unknown"

        if self._city_reader is not None:
            try:
                city = self._city_reader.city(ip_address)
                country_iso = city.country.iso_code or "XX"
                country_name = city.country.name or "Unknown"
                city_name = city.city.name or "Unknown"
                latitude = city.location.latitude
                longitude = city.location.longitude
            except geoip2.errors.AddressNotFoundError:
                pass

        if self._asn_reader is not None:
            try:
                asn = self._asn_reader.asn(ip_address)
                asn_number = asn.autonomous_system_number
                asn_org = asn.autonomous_system_organization or "Unknown"
            except geoip2.errors.AddressNotFoundError:
                pass

        return GeoEnrichment(
            ip_address=ip_address,
            country_iso=country_iso,
            country_name=country_name,
            city_name=city_name,
            latitude=latitude,
            longitude=longitude,
            asn_number=asn_number,
            asn_org=asn_org,
            geo_source="maxmind_geolite2",
            db_version=self._db_version,
        )

    def close(self) -> None:
        """Close any open MMDB readers."""
        if self._city_reader is not None:
            self._city_reader.close()
        if self._asn_reader is not None:
            self._asn_reader.close()
