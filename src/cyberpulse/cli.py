"""Command-line interface for CyberPulse Phase 02 ingestion and diagnostics."""

from __future__ import annotations

import argparse
import logging
import sys

from .config import load_settings
from .db.connection import check_connectivity
from .db.migrations import apply_migrations
from .scheduler import run_source_once, start_scheduler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberpulse", description="CyberPulse CTI Pipeline CLI")
    parser.add_argument("--check-db", action="store_true", help="Verify PostgreSQL SELECT 1")
    parser.add_argument("--init-db", action="store_true", help="Apply SQL migrations")
    parser.add_argument("--once", action="store_true", help="Run a manual single collection")
    parser.add_argument(
        "--source",
        choices=["all", "cisa_kev", "urlhaus", "threatfox"],
        default="all",
        help="Target source for --once",
    )
    parser.add_argument("--schedule", action="store_true", help="Start APScheduler daemon")
    args = parser.parse_args(argv)

    settings = load_settings()

    if args.check_db:
        ok, ms, msg = check_connectivity(settings)
        print(f"DB Check: {'PASS' if ok else 'FAIL'} ({ms:.1f} ms) - {msg}")
        return 0 if ok else 1

    if args.init_db:
        applied = apply_migrations(settings)
        print("Applied migrations:", ", ".join(applied))
        return 0

    if args.once:
        sources = ["cisa_kev", "urlhaus", "threatfox"] if args.source == "all" else [args.source]
        exit_code = 0
        for src in sources:
            res = run_source_once(src, settings)
            print(res.model_dump_json())
            if res.status == "failed":
                exit_code = 1
        return exit_code

    if args.schedule:
        start_scheduler(settings)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
