"""PostgreSQL connection helper using psycopg 3."""

from __future__ import annotations

import time
from typing import Any

import psycopg

from ..config import Settings


def get_connection(settings: Settings) -> psycopg.Connection[Any]:
    """Open a PostgreSQL connection using the configured ingestion role."""
    if not settings.has_db_credentials():
        raise RuntimeError(
            "PostgreSQL ingestion credentials are not configured in .env "
            "(PGUSER_INGEST / PGPASSWORD_INGEST)."
        )
    return psycopg.connect(settings.ingest_dsn())


def check_connectivity(settings: Settings) -> tuple[bool, float, str]:
    """Run SELECT 1 and return (ok, latency_ms, message)."""
    t0 = time.perf_counter()
    try:
        with get_connection(settings) as conn:
            row = conn.execute("SELECT 1").fetchone()
        ms = (time.perf_counter() - t0) * 1000.0
        return (row == (1,)), ms, "SELECT 1 succeeded"
    except Exception as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        return False, ms, f"{type(exc).__name__}: {exc}"
