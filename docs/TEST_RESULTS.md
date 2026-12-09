# CyberPulse — Phase 02: Test Results

**Command:** `d:\cyberpulse\sandbox\.venv\Scripts\pytest.exe -v d:\cyberpulse\tests`  
**Result:** **18 passed in 1.84s** (`Python 3.14.3`, `pytest 9.2.0`)

| Test Area | Result | Evidence / Notes |
| :--- | :--- | :--- |
| 1. Auth handling (`urlhaus`, `threatfox`) | **PASS** | `test_missing_auth_key_rejected` |
| 2. API response validation | **PASS** | `test_kev_dedup_and_invalid_record_counting`, `test_urlhaus_payload_validation_and_missing_fields`, `test_threatfox_payload_validation_and_provenance` |
| 3. Timestamp normalization | **PASS** | `test_timestamp_normalization_utc` |
| 4. Indicator classification & defanging | **PASS** | `test_executable_filenames_not_classified_as_domains`, `test_classify_indicator_types`, `test_defang_indicator`, `test_extract_ip_skips_private_and_extracts_public` |
| 5. Deduplication | **PASS** | `test_kev_dedup_and_invalid_record_counting`, `test_repeated_ingestion_and_run_logging` |
| 6. DB persistence & repeated ingestion | **PASS (Mocked)** | `test_repeated_ingestion_and_run_logging` (live PostgreSQL **BLOCKED** pending `.env` creds) |
| 7. Transaction rollback | **PASS (Mocked)** | `test_transaction_rollback_on_error` |
| 8. Missing fields & invalid records | **PASS** | Rejected counts verified in KEV & URLhaus tests |
| 9. API timeout & 429 retry | **PASS** | `test_retry_on_429_and_timeout_handling` |
| 10. Scheduler & run logging | **PASS** | `test_scheduler_registers_independent_jobs`, `test_run_source_once_records_failed_auth` |
| 11. GeoIP2 optional degradation | **PASS** | `test_optional_geoip2_degrades_gracefully` |
| 12. Credential protection | **PASS** | `test_settings_redacts_secrets`, `test_gitignore_protects_sensitive_artifacts` |
| 13. Live CISA KEV API | **PASS** | `test_live_cisa_kev_catalog_fetch` (live `cisa.gov` JSON) |
| 14. Live PostgreSQL `SELECT 1` | **FAIL / BLOCKED** | `python -m cyberpulse.cli --check-db` → `RuntimeError: PostgreSQL ingestion credentials are not configured in .env` |
| 15. Power BI connectivity & APR | **BLOCKED** | Power BI Desktop not installed |

## Phase 02B Update (`pytest` with Guarded PostgreSQL Integration Suite)
- **Command:** `d:\cyberpulse\sandbox\.venv\Scripts\pytest.exe -v d:\cyberpulse\tests`
- **Result:** **18 passed, 2 skipped in 2.21s**
  - **Unit / Mocked Tests:** `17 passed`
  - **Live API Tests (CISA KEV):** `1 passed` (`test_live_cisa_kev_catalog_fetch`)
  - **Real PostgreSQL Integration Tests (`tests/test_postgres_integration.py`):** `2 skipped` (blocked until `.env` has authorized PostgreSQL credentials)
