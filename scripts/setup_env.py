"""Interactive, zero-exposure credential & PostgreSQL setup for CyberPulse.

Usage:
    d:\\cyberpulse\\sandbox\\.venv\\Scripts\\python.exe d:\\cyberpulse\\scripts\\setup_env.py
"""

from __future__ import annotations

import getpass
import secrets
from pathlib import Path

import psycopg
from psycopg import sql

from cyberpulse.config import load_settings
from cyberpulse.db.connection import check_connectivity
from cyberpulse.db.migrations import apply_migrations

ROOT_DIR = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT_DIR / ".env"


def _connect_admin(admin_user: str, admin_password: str) -> tuple[psycopg.Connection, int]:
    """Try PostgreSQL 18 (5432) first, falling back to PostgreSQL 19 (5433)."""
    for port in (5432, 5433):
        try:
            conn = psycopg.connect(
                host="localhost",
                port=port,
                dbname="postgres",
                user=admin_user,
                password=admin_password,
                connect_timeout=5,
                autocommit=True,
            )
            return conn, port
        except psycopg.OperationalError:
            continue
    raise RuntimeError(
        "Could not authenticate to PostgreSQL on port 5432 (PG 18) or 5433 (PG 19)."
    )


def _ensure_role(cur: psycopg.Cursor, role_name: str, password: str) -> bool:
    exists = cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,)).fetchone()
    if exists:
        print(f"[INFO] Role '{role_name}' already exists; preserving existing role.")
        return False
    cur.execute(
        sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(
            sql.Identifier(role_name),
            sql.Literal(password),
        )
    )
    print(f"[OK] Created role '{role_name}'.")
    return True


def main() -> int:
    print("=== CyberPulse Interactive Setup ===")
    print("Inputs are hidden. Nothing is logged or printed.\n")

    if ENV_PATH.exists():
        print(f"[INFO] {ENV_PATH} already exists. Aborting overwrite to protect existing credentials.")
        print("Delete or edit .env manually if you intend to reconfigure.")
        return 0

    admin_user = input("PostgreSQL admin username [postgres]: ").strip() or "postgres"
    admin_password = getpass.getpass(f"Password for PostgreSQL '{admin_user}': ")
    abusech_key = getpass.getpass("abuse.ch Auth-Key (from https://auth.abuse.ch/): ").strip()

    ingest_pw = secrets.token_urlsafe(24)
    readonly_pw = secrets.token_urlsafe(24)

    admin_conn, port = _connect_admin(admin_user, admin_password)
    print(f"[OK] Connected to PostgreSQL on port {port}.")

    try:
        with admin_conn.cursor() as cur:
            db_exists = cur.execute(
                "SELECT 1 FROM pg_database WHERE datname = 'cyberpulse'"
            ).fetchone()
            if not db_exists:
                cur.execute("CREATE DATABASE cyberpulse WITH ENCODING 'UTF8'")
                print("[OK] Created database 'cyberpulse'.")
            else:
                print("[INFO] Database 'cyberpulse' already exists; reusing safely.")

            _ensure_role(cur, "cyberpulse_ingest", ingest_pw)
            _ensure_role(cur, "cyberpulse_reader", readonly_pw)
    finally:
        admin_conn.close()

    # Grant least-privilege schema permissions inside cyberpulse DB
    with psycopg.connect(
        host="localhost",
        port=port,
        dbname="cyberpulse",
        user=admin_user,
        password=admin_password,
        autocommit=True,
    ) as db_conn:
        with db_conn.cursor() as cur:
            cur.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            cur.execute("GRANT USAGE, CREATE ON SCHEMA public TO cyberpulse_ingest")
            cur.execute("GRANT USAGE ON SCHEMA public TO cyberpulse_reader")
            cur.execute(
                "GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO cyberpulse_ingest"
            )
            cur.execute(
                "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cyberpulse_ingest"
            )
            cur.execute(
                "GRANT SELECT ON ALL TABLES IN SCHEMA public TO cyberpulse_reader"
            )
            cur.execute(
                "ALTER DEFAULT PRIVILEGES FOR ROLE cyberpulse_ingest IN SCHEMA public "
                "GRANT SELECT ON TABLES TO cyberpulse_reader"
            )
            cur.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                "GRANT SELECT, INSERT, UPDATE ON TABLES TO cyberpulse_ingest"
            )
            cur.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO cyberpulse_ingest"
            )
            cur.execute(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
                "GRANT SELECT ON TABLES TO cyberpulse_reader"
            )
        print("[OK] Applied least-privilege permissions for ingest & reader roles.")

    env_content = "\n".join([
        f"PGHOST=localhost",
        f"PGPORT={port}",
        "PGDATABASE=cyberpulse",
        "PGUSER_INGEST=cyberpulse_ingest",
        f"PGPASSWORD_INGEST={ingest_pw}",
        "PGUSER_READONLY=cyberpulse_reader",
        f"PGPASSWORD_READONLY={readonly_pw}",
        f"ABUSECH_AUTH_KEY={abusech_key}",
        "GEOIP2_CITY_DB_PATH=",
        "GEOIP2_ASN_DB_PATH=",
        "GEOIP2_DB_VERSION=unknown",
        "HTTP_TIMEOUT_SECONDS=15",
        "MAX_RETRIES=3",
        "URLHAUS_INTERVAL_MINUTES=5",
        "THREATFOX_INTERVAL_MINUTES=15",
        "CISA_KEV_INTERVAL_HOURS=6",
        "",
    ])
    ENV_PATH.write_text(env_content, encoding="utf-8")
    print(f"[OK] Wrote {ENV_PATH} (gitignored).")

    settings = load_settings(ENV_PATH)
    applied = apply_migrations(settings)
    print(f"[OK] Applied migrations: {', '.join(applied)}")

    ok, ms, msg = check_connectivity(settings)
    print(f"[{'OK' if ok else 'FAIL'}] Authenticated SELECT 1 ({ms:.1f} ms): {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
