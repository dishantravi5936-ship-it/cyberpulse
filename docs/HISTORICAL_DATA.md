# CyberPulse — Phase 02: Historical Data Coverage

- **CISA KEV:** Full historical catalog (all `1,815` exploited CVEs since catalog inception with `dateAdded` and `dueDate`) is returned in every single catalog fetch. **Coverage: Complete.**
- **ThreatFox:** `get_iocs` API supports `days=1..7` for recent live polling; official CSV/ZIP exports cover up to 6 months (expired IOCs >6 months are purged by abuse.ch). Requires `ABUSECH_AUTH_KEY`. **Coverage: Up to 6 months once key is configured.**
- **URLhaus:** `v1/urls/recent/` provides recent submissions; full/30-day authenticated CSV dumps are available with `Auth-Key`. **Coverage: Recent + 30-day/full authenticated dump once key is configured.**
- **Limitation & Rule:** No historical months will be fabricated; dashboard time ranges will explicitly reflect actual collected and source-available history.
