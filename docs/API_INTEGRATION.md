# CyberPulse — Phase 02: API Integration

| Source | Endpoint & Method | Auth | Rate Limit / Interval | Live Status |
| :--- | :--- | :--- | :--- | :--- |
| **CISA KEV** | `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | None | Poll every `6h` | **PASS** (live fetch verified in `pytest`: `>1,000` CVEs, `0` rejected) |
| **URLhaus** | `GET https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/` | `Auth-Key` header | Poll every `>= 5m` | **BLOCKED (Auth Pending)** — endpoint reachable (`HTTP 401`); parser & auth error handling tested via fixtures |
| **ThreatFox** | `POST https://threatfox-api.abuse.ch/api/v1/` (`{"query":"get_iocs","days":1}`) | `Auth-Key` header | Poll every `15m` | **BLOCKED (Auth Pending)** — endpoint reachable (`HTTP 401`); parser & auth error handling tested via fixtures |

## Safety & Retry Guarantees
- Bounded retries (`MAX_RETRIES=3`) with exponential backoff and `Retry-After` respect on `HTTP 429`.
- `HTTP 401/403` raises `CollectorAuthError` immediately without retrying or logging secrets.
- No malware payloads downloaded; no reported malicious URLs visited.
