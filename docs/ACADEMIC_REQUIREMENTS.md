# CyberPulse — Phase 01: Academic Requirements Mapping

| Academic Requirement | Fulfillment Source | Existing / Reusable vs. Custom |
| :--- | :--- | :--- |
| **Clear Problem Statement** | Security analysts lack a unified, near-real-time, analytically sound view separating active IOCs from exploited CVEs. | Custom framing |
| **5 Analytical Sub-Problems** | 1. Temporal IOC surge & `online`/`offline` persistence (URLhaus)<br>2. Malware family & confidence distribution (ThreatFox)<br>3. Active exploitation & ransomware linkage (CISA KEV)<br>4. Infrastructure hosting concentration (GeoLite2/ASN)<br>5. Feed freshness, overlap & collection reliability (`etl_collection_run`) | Custom analytical design |
| **Genuine Data Sources** | CISA KEV (verified), URLhaus & ThreatFox (verified reachable; `Auth-Key` needed), GeoLite2 (optional) | Existing public APIs |
| **Power Query Transformations** | PostgreSQL DirectQuery folding + Power Query M type/timezone/defang normalization | Custom M queries |
| **DAX Measures** | Distinct IOC counts, KEV CVE counts, % `online`, 7-day rolling averages, freshness lag, SVG KPI badges | Custom DAX + MCP validation |
| **Star Schema Modelling** | `dim_indicator`, `dim_malware_family`, `dim_date`, `dim_geo_asn`, `dim_exploited_vulnerability`, `fact_indicator_observation`, `fact_indicator_status_snapshot` | Custom DDL + TMDL |
| **Advanced Data Visualization** | Deneb (Vega-Lite) timelines/dot-plots (`avatorl/Deneb-Vega-Templates` MIT), SVG KPI cards, Azure Map | Reused templates + custom specs |
| **Interactive Slicers & Drill-Through** | Native Power BI slicers (Date, Source, IOC Type, Status, Malware) + Indicator/CVE drill-through page | Custom PBIR |
| **Historical Trend Analysis** | `fact_indicator_status_snapshot` & `fact_indicator_observation` time series | Custom Python + PostgreSQL |
| **Near-Real-Time Refresh** | `APScheduler` (5–15 min polling) → PostgreSQL → Power BI DirectQuery + Automatic Page Refresh | Existing libs + custom wiring |
| **Meaningful Decision Insights** | Prioritize patching KEV CVEs with known ransomware use; block `online` high-confidence IOCs | Custom DAX & UX |
