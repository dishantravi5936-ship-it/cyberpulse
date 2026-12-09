"""SQL migration runner for CyberPulse PostgreSQL schema."""

from __future__ import annotations

from pathlib import Path

from ..config import Settings
from .connection import get_connection


def apply_migrations(settings: Settings, sql_dir: Path | None = None) -> list[str]:
    """Apply ordered schema and view migrations idempotently."""
    target_dir = sql_dir or Path(__file__).resolve().parents[3] / "sql"
    migration_files = sorted(
        p for p in target_dir.glob("*.sql") if not p.name.endswith(".template")
    )
    applied: list[str] = []

    with get_connection(settings) as conn:
        for path in migration_files:
            sql_text = path.read_text(encoding="utf-8")
            with conn.transaction():
                conn.execute(sql_text)
            applied.append(path.name)

    return applied
