# CyberPulse — Phase 02: Pipeline Reliability & Operations

## Scheduling & Failure Isolation
- **Scheduler:** `APScheduler` `BlockingScheduler` (`UTC`) in `src/cyberpulse/scheduler.py`.
- **Independent Intervals:** URLhaus (`>= 5 min`), ThreatFox (`15 min`), CISA KEV (`6 hours`).
- **Duplicate Job Prevention:** `max_instances=1`, `coalesce=True`.
- **Zero-Record vs. Failed Run Distinction:** A valid response with `0` new records logs `status='success'` (`records_received=0`), whereas auth/network/validation failures log `status='failed'` with sanitized `error_message`.
- **Graceful Shutdown:** Handles `SIGINT` and `SIGTERM` cleanly.

## Operational Commands (From `D:\cyberpulse`)
- **Configure environment:** `Copy-Item .env.example .env` (then populate authorized credentials).
- **Verify PostgreSQL:** `d:\cyberpulse\sandbox\.venv\Scripts\python.exe -m cyberpulse.cli --check-db`
- **Initialize schema & views:** `d:\cyberpulse\sandbox\.venv\Scripts\python.exe -m cyberpulse.cli --init-db`
- **Manual single collection (demo):** `d:\cyberpulse\sandbox\.venv\Scripts\python.exe -m cyberpulse.cli --once --source cisa_kev`
- **Start scheduled collector:** `d:\cyberpulse\sandbox\.venv\Scripts\python.exe -m cyberpulse.cli --schedule`
- **Run test suite:** `d:\cyberpulse\sandbox\.venv\Scripts\pytest.exe -v d:\cyberpulse\tests`
- **Stop scheduler safely:** Press `Ctrl+C` (`SIGINT`) in the terminal.
