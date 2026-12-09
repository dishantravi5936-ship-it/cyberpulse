# CyberPulse — Phase 01: Power BI Automation & Antigravity Feasibility

## 1. Automation Capabilities
- **Semantic Model (`TMDL`) & `powerbi-modeling-mcp`:**
  - `microsoft/powerbi-modeling-mcp` (`MIT`) runs via `npx -y @microsoft/powerbi-modeling-mcp@latest --start` (Node.js `v24.15.0` & npm `11.12.1` verified).
  - Supports automated CRUD on tables, columns, relationships, DAX measures, calculation groups, best-practice checks, and DAX query validation.
  - **Limitation (Verified in README):** Cannot modify report pages, visual layouts, or diagram layouts.
- **Report Layer (`PBIR` JSON & `Deneb` Vega-Lite):**
  - Enhanced Report Format (`PBIR`) stores each page and visual as modular JSON files.
  - Antigravity can author/edit `PBIR` JSON, custom dark-SOC `Theme.json` (using `PowerBI-ThemeTemplates` schema), and `Deneb` Vega-Lite JSON specs directly on disk.

## 2. Current Status
- **NOT TESTED** locally because Power BI Desktop is not installed yet.

## 3. Manual Actions Required Inside Power BI Desktop
1. Free `10–15 GB` on `C:\` and install **Power BI Desktop (64-bit)**.
2. Create initial `CyberPulse.pbip` project in `D:\cyberpulse\powerbi\`.
3. Configure **PostgreSQL DirectQuery** connection (`localhost:5432`, database `cyberpulse`) and enter credentials.
4. Install **Deneb** from AppSource.
5. Enable **Automatic Page Refresh** (Fixed Interval or Change Detection) on live-monitoring pages.
