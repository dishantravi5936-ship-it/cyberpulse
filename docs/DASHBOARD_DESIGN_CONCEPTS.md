# CyberPulse — Phase 01: Dashboard Design Concepts

Three distinct dark-SOC dashboard concepts were designed using insights from `RahulprakashPagar`, `Shashwath-K`, `PowerBI-ThemeTemplates`, and `Deneb-Vega-Templates`. *(All mockup figures below are illustrative wireframe placeholders, not live statistics.)*

---

## Concept 1: Enterprise Intelligence Command Centre *(Recommended)*
- **Aesthetic:** Deep obsidian canvas (`#0B101B`), elevated slate cards (`#131B2E`), subtle `1px` borders (`#1F2A44`), semantic accents: Cyan (`#38BDF8`) for informational, Amber (`#F59E0B`) for elevated/ransomware-linked, Coral Red (`#EF4444`) for `online` active malware URLs, Emerald (`#10B981`) for `offline`/remediated.
- **Pages:** (1) Executive SOC Overview, (2) Live IOC & Malware Stream, (3) CISA KEV Vulnerability Exposure, (4) Infrastructure Geo-Distribution, (5) Indicator Drill-Through & Freshness Audit.
- **Wireframe (Page 1 — Executive SOC Overview):**
  ```text
  +-----------------------------------------------------------------------------------+
  | CYBERPULSE // THREAT INTEL COMMAND   [Timeframe v] [Feed v] [Status v]  Fresh: 2m |
  +----------------+----------------+----------------+----------------+---------------+
  | Active URLs    | ThreatFox IOCs | CISA KEV CVEs  | Ransomware-KEV | Feed Health   |
  | [Demo: 1,240]  | [Demo: 4,812]  | [Demo: 1,815]  | [Demo: 312]    | [3/3 OK]      |
  +----------------+----------------+----------------+----------------+---------------+
  | Global Hosting Infrastructure Map       | IOC Ingestion & Status Timeline (Deneb) |
  | (Azure Map / Filled Map - Country/ASN)  | [Stacked Area / Bar: online vs offline] |
  +-----------------------------------------+-----------------------------------------+
  | Top Malware Families (Deneb Bar/Dot)    | Recent CISA KEV Additions (Table)       |
  +-----------------------------------------+-----------------------------------------+
  ```
- **Feasibility & Performance:** High. Uses native Power BI + Deneb + SVG KPI cards; DirectQuery-safe with indexed PostgreSQL views.

## Concept 2: Premium Minimal Cyber Analytics
- **Aesthetic:** Ultra-clean dark charcoal (`#111317`), borderless cards relying on subtle tonal elevation (`#181B21`), high-contrast typography (`Segoe UI Semibold` + monospace IOCs), minimal 2-color palette.
- **Focus:** Maximum chart readability and academic clarity (slope charts, dot-strip plots, small multiples) with fewer simultaneous visuals per page (faster DirectQuery APR).

## Concept 3: Geospatial Threat Intelligence Platform
- **Aesthetic:** Map-first full-bleed dark canvas (`70%` viewport Azure Map / Deneb Choropleth) with floating translucent KPI rail and collapsible right-hand indicator inspector.
- **Focus:** Infrastructure hosting hotspots (country/ASN), explicitly labeled *"Approximate Hosting Infrastructure — Not Attacker Attribution."*
- **Trade-off:** Map rendering + high-frequency APR can be heavier on 16 GB RAM laptops.

## Recommendation
**Concept 1 (Enterprise Intelligence Command Centre)** with Concept 2's typography and restrained color discipline — best balance of SOC command presence, academic rigor, and DirectQuery performance. *(Awaiting user review before finalizing.)*
