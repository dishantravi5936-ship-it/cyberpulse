# CyberPulse — Phase 01: Source Code Analysis

File- and function-level inspection of the acquired repositories in `D:\cyberpulse\upstream\`.

---

## 1. `frangelbarrera/aegistrace-threat-intelligence` (`MIT`)
- **`aegistrace/collectors.py`:**
  - `fetch_urlhaus()` (L117): Fetches `https://urlhaus.abuse.ch/downloads/csv_recent/` without `Auth-Key`. **Live test showed `HTTP 410 Gone`** — endpoint is deprecated/removed for unauthenticated bulk CSV access.
  - `fetch_otx()` (L44) & `_parse_iso()` (L81): Clean ISO-8601 parsing with fallback; `fetch_otx` skips gracefully if API key is missing.
  - `_parse_datetime()` (L35): Reusable UTC string parser.
- **`aegistrace/ioc_extractor.py`:**
  - `extract_iocs()` (L72), `_extract_from_text()` (L41), `IPV4_RE`, `DOMAIN_RE`, `MD5_RE`, `SHA1_RE`, `SHA256_RE`: Functional test revealed a **false-positive bug** — `DOMAIN_RE` matches filenames in URLs (e.g., `bad.exe` classified as `domain`). Must filter file extensions or use `urlparse().hostname` for URLs.
- **`aegistrace/storage.py`:**
  - `init_db()`, `save_threats()`, `save_iocs()`: Append-only SQLite with no deduplication and overwrites timestamps with `datetime.now().isoformat()`. **Not suitable for CyberPulse** (we need idempotent PostgreSQL upserts and preserved source timestamps).

## 2. `abusech/URLhaus` & `abusech/ThreatFox` (`None` license)
- **`URLhaus/lookup_url.py`:** Demonstrates `POST https://urlhaus-api.abuse.ch/v1/url/` with `headers={"Auth-Key": auth_key}`.
- **`ThreatFox/threatfox_query_recent-iocs.py`:** Demonstrates `POST https://threatfox-api.abuse.ch/api/v1/` with `headers={"Auth-Key": auth_key}` and JSON body `{"query": "get_iocs", "days": N}`.

## 3. `Dogra56/Cyber-Threat-Intelligence-Dashboard-Using-POWER-BI` (`None` license)
- **Critical Issues Found:**
  - `nvd_cves.py` (L5): Hardcodes a plaintext NVD API key in source control.
  - `test_threatfox.py` (L6-15): Uses deprecated unauthenticated `https://threatfox.abuse.ch/api/v1/` form-encoded POST.
  - `threat_severity_model.py`: Synthesizes arbitrary severity labels.
  - Contains **no `.pbix` or `.pbip` file** (only a Power BI Service link).
- **Verdict:** **Rejected.** Used strictly as a negative example / anti-pattern check.

## 4. `RahulprakashPagar/Cybersecurity-Threat-Analysis-dashboard-using-PowerBi` (`MIT`)
- Contains `Dashboard.pbix` (5 MB) + static Kaggle CSV (`Global_Cybersecurity_Threats_2015-2024.csv`).
- Useful as a visual/KPI layout reference (CISO KPI strip, country map, attack vector breakdown). Cannot be opened locally until Power BI Desktop is installed.

## 5. `Shashwath-K/Cybersecurity-Demo-Dashboard` (`None` license)
- Contains `Cybersecurity_analysis.pbix` (443 KB), 3 synthetic CSVs (`Dim_Asset.csv`, `Dim_Compliance.csv`, `Fact_Incidents.csv`), and screenshots (`CISO_View.png`, `SOC_Operations_View.png`, `Data_Model.png`).
- Useful as a **star-schema & CISO/SOC multi-view design reference** only.

## 6. `avatorl/Deneb-Vega-Templates` (`MIT`) & `MattRudy/PowerBI-ThemeTemplates` (`Unlicense`)
- `Deneb-Vega-Templates`: Contains modular Vega JSON templates (`column-chart`, `dot-plot`, `lollipop`, `barcode-plot`, `heatmap`, etc.) based on the FT Visual Vocabulary.
- `PowerBI-ThemeTemplates`: `GlobalLevelTemplate.json` and `tests/testSchema.json` provide exact Power BI theme JSON schema properties (`visualStyles`, `textClasses`, `dataColors`).

## 7. `microsoft/powerbi-modeling-mcp` (`MIT`)
- `README.md`: Runs as a local `stdio` MCP server via `npx -y @microsoft/powerbi-modeling-mcp@latest --start` (with `--accepteula`). Supports full semantic model CRUD, TMDL editing, best-practice rules, and DAX query validation. **Cannot edit report pages/visuals** (PBIR handles those).
