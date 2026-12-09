"""Configuration loader for CyberPulse.

Loads environment variables from an ignored local .env file without ever
exposing secrets in logs or exception messages.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings loaded from environment variables."""

    pg_host: str
    pg_port: int
    pg_database: str
    pg_user_ingest: str
    pg_password_ingest: str
    pg_user_readonly: str
    pg_password_readonly: str
    abusech_auth_key: str
    geoip2_city_db_path: str
    geoip2_asn_db_path: str
    geoip2_db_version: str
    http_timeout_seconds: float
    max_retries: int
    urlhaus_interval_minutes: int
    threatfox_interval_minutes: int
    cisa_kev_interval_hours: int

    def ingest_dsn(self) -> str:
        """Build a PostgreSQL DSN for the least-privilege ingestion role."""
        return (
            f"host={self.pg_host} port={self.pg_port} dbname={self.pg_database} "
            f"user={self.pg_user_ingest} password={self.pg_password_ingest} connect_timeout=5"
        )

    def has_db_credentials(self) -> bool:
        """Return True when non-placeholder ingestion DB credentials are configured."""
        return bool(
            self.pg_user_ingest
            and self.pg_password_ingest
            and not self.pg_password_ingest.startswith("CHANGE_ME")
        )

    def has_abusech_key(self) -> bool:
        """Return True when a non-placeholder abuse.ch Auth-Key is configured."""
        return bool(
            self.abusech_auth_key
            and not self.abusech_auth_key.startswith("CHANGE_ME")
        )

    def __repr__(self) -> str:
        """Redact sensitive fields in string representations."""
        return (
            f"Settings(pg_host={self.pg_host!r}, pg_port={self.pg_port}, "
            f"pg_database={self.pg_database!r}, pg_user_ingest={self.pg_user_ingest!r}, "
            f"has_db_credentials={self.has_db_credentials()}, "
            f"has_abusech_key={self.has_abusech_key()})"
        )


def load_settings(env_path: Path | None = None) -> Settings:
    """Load settings from .env (if present) and process environment."""
    if env_path is not None:
        load_dotenv(dotenv_path=env_path, override=False)
    else:
        load_dotenv(override=False)

    return Settings(
        pg_host=os.getenv("PGHOST", "localhost"),
        pg_port=int(os.getenv("PGPORT", "5432")),
        pg_database=os.getenv("PGDATABASE", "cyberpulse"),
        pg_user_ingest=os.getenv("PGUSER_INGEST", ""),
        pg_password_ingest=os.getenv("PGPASSWORD_INGEST", ""),
        pg_user_readonly=os.getenv("PGUSER_READONLY", ""),
        pg_password_readonly=os.getenv("PGPASSWORD_READONLY", ""),
        abusech_auth_key=os.getenv("ABUSECH_AUTH_KEY", ""),
        geoip2_city_db_path=os.getenv("GEOIP2_CITY_DB_PATH", ""),
        geoip2_asn_db_path=os.getenv("GEOIP2_ASN_DB_PATH", ""),
        geoip2_db_version=os.getenv("GEOIP2_DB_VERSION", "unknown"),
        http_timeout_seconds=float(os.getenv("HTTP_TIMEOUT_SECONDS", "15")),
        max_retries=int(os.getenv("MAX_RETRIES", "3")),
        urlhaus_interval_minutes=int(os.getenv("URLHAUS_INTERVAL_MINUTES", "5")),
        threatfox_interval_minutes=int(os.getenv("THREATFOX_INTERVAL_MINUTES", "15")),
        cisa_kev_interval_hours=int(os.getenv("CISA_KEV_INTERVAL_HOURS", "6")),
    )
