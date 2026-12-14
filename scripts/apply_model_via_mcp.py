"""Create all CyberPulse relationships and DAX measures in the live Power BI Desktop model via Modeling MCP."""

from __future__ import annotations

import json
from scripts.pbi_mcp_client import run_mcp_calls

T_LIVE = "public vw_live_ioc_overview"
T_UNIQ = "public vw_unique_indicators"
T_TREND = "public vw_ioc_daily_trend"
T_KEV = "public vw_kev_vulnerability_summary"
T_HEALTH = "public vw_pipeline_health_latest"
T_DATE = "public dim_date"
T_TSTATS = "public vw_ioc_temporal_stats"
T_PARETO = "public vw_malware_pareto"
T_KEVVP = "public vw_kev_vendor_product_analytics"

MEASURES = [
    (T_LIVE, "Unique Reported Indicators", f"DISTINCTCOUNT('{T_LIVE}'[indicator_id])", "#,##0"),
    (T_LIVE, "Source Indicator Records", f"COUNTROWS('{T_LIVE}')", "#,##0"),
    (T_UNIQ, "Total Observations Logged", f"SUM('{T_UNIQ}'[observation_count])", "#,##0"),
    (T_LIVE, "Online Malicious URLs", f"CALCULATE(DISTINCTCOUNT('{T_LIVE}'[indicator_id]), '{T_LIVE}'[current_url_status] = \"online\")", "#,##0"),
    (T_LIVE, "Pct Online URLs", f"DIVIDE([Online Malicious URLs], CALCULATE(DISTINCTCOUNT('{T_LIVE}'[indicator_id]), '{T_LIVE}'[indicator_type] = \"url\"), 0)", "0.0%"),
    (T_LIVE, "Distinct Malware Families", f"CALCULATE(DISTINCTCOUNT('{T_LIVE}'[malware_family]), '{T_LIVE}'[malware_family] <> \"Unknown\")", "#,##0"),
    (T_LIVE, "Avg Reported Confidence", f"AVERAGE('{T_LIVE}'[confidence_level])", "0.0"),
    (T_KEV, "Known Exploited Vulnerabilities", f"DISTINCTCOUNT('{T_KEV}'[cve_id])", "#,##0"),
    (T_KEV, "Ransomware-Linked KEVs", f"CALCULATE(DISTINCTCOUNT('{T_KEV}'[cve_id]), '{T_KEV}'[known_ransomware_campaign_use] = \"Known\")", "#,##0"),
    (T_KEV, "Pct Ransomware KEVs", "DIVIDE([Ransomware-Linked KEVs], [Known Exploited Vulnerabilities], 0)", "0.0%"),
    (T_KEV, "Distinct Affected Vendors", f"DISTINCTCOUNT('{T_KEV}'[vendor_project])", "#,##0"),
    (T_TREND, "Daily Unique IOCs", f"SUM('{T_TREND}'[unique_indicators_reported])", "#,##0"),
    (T_TREND, "Rolling 7D Avg IOCs", f"VAR MaxD = MAX('{T_DATE}'[full_date]) RETURN AVERAGEX(DATESINPERIOD('{T_DATE}'[full_date], MaxD, -7, DAY), [Daily Unique IOCs])", "#,##0.0"),
    (T_TREND, "Reporting Spike Flag", "VAR Curr = [Daily Unique IOCs] VAR Avg7 = [Rolling 7D Avg IOCs] RETURN IF(Avg7 > 0 && Curr > Avg7 * 1.5, \"SPIKE\", \"NORMAL\")", None),
    (T_HEALTH, "Last Successful Sync UTC", f"MAX('{T_HEALTH}'[last_successful_sync_utc])", "yyyy-mm-dd hh:nn:ss"),
    (T_HEALTH, "Healthy Feeds Count", f"CALCULATE(COUNTROWS('{T_HEALTH}'), '{T_HEALTH}'[last_run_status] = \"success\")", "0"),
    (T_HEALTH, "Total Feeds Count", f"COUNTROWS('{T_HEALTH}')", "0"),
    (T_HEALTH, "Feed Health Summary", "[Healthy Feeds Count] & \" / \" & [Total Feeds Count] & \" Feeds Healthy\"", None),
    (T_HEALTH, "Feed Success Rate Pct", "DIVIDE([Healthy Feeds Count], [Total Feeds Count], 0)", "0.0%"),
    (T_HEALTH, "Avg Collection Latency ms", f"AVERAGE('{T_HEALTH}'[duration_ms])", "#,##0"),
    (T_HEALTH, "Feed Status Color", f"VAR st = SELECTEDVALUE('{T_HEALTH}'[last_run_status], \"unknown\") RETURN SWITCH(st, \"success\", \"#10B981\", \"partial\", \"#F59E0B\", \"failed\", \"#EF4444\", \"#94A3B8\")", None),
    (T_LIVE, "Dynamic Dashboard Title", f"VAR Src = SELECTEDVALUE('{T_LIVE}'[source_name], \"All Threat Feeds\") RETURN \"CYBERPULSE // \" & Src & \" — Live Threat & Vulnerability Intelligence\"", None),
    (T_UNIQ, "GeoIP Coverage Pct", f"COALESCE(DIVIDE(CALCULATE(DISTINCTCOUNT('{T_UNIQ}'[indicator_id]), '{T_UNIQ}'[approx_infra_country_iso] <> \"XX\", NOT ISBLANK('{T_UNIQ}'[approx_infra_country_iso])), DISTINCTCOUNT('{T_UNIQ}'[indicator_id]), 0), 0)", "0.0%"),
    (T_PARETO, "Top 5 Malware Share Pct", f"COALESCE(DIVIDE(CALCULATE(SUM('{T_PARETO}'[unique_indicators]), '{T_PARETO}'[concentration_rank] <= 5), SUM('{T_PARETO}'[unique_indicators]), 0), 0)", "0.0%"),
    (T_TSTATS, "Latest PoP Change Pct", f"VAR _maxD = MAX('{T_TSTATS}'[reported_date_utc]) RETURN COALESCE(CALCULATE(AVERAGE('{T_TSTATS}'[pct_change_prev_day]), '{T_TSTATS}'[reported_date_utc] = _maxD) / 100, 0)", "+0.0%;-0.0%;0.0%"),
    (T_KEVVP, "Avg KEV Remediation Window Days", f"COALESCE(AVERAGE('{T_KEVVP}'[avg_remediation_days]), 0)", "#,##0.0"),
    (T_KEVVP, "Past-Due KEV Count", f"COALESCE(SUM('{T_KEVVP}'[past_due_count]), 0)", "#,##0"),
    (T_LIVE, "URL Indicator Count", f"CALCULATE(DISTINCTCOUNT('{T_LIVE}'[indicator_id]), '{T_LIVE}'[indicator_type] = \"url\")", "#,##0"),
    (T_HEALTH, "Live Sync Status Text", "\"● LIVE SYNC • \" & FORMAT([Last Successful Sync UTC], \"hh:nn:ss AM/PM\") & \" UTC • DirectQuery\"", None),
    (T_TREND, "IOC Sparkline SVG", f"VAR _pts = TOPN(14, ADDCOLUMNS(SUMMARIZE('{T_TREND}', '{T_TREND}'[reported_date_utc]), \"@v\", [Daily Unique IOCs]), '{T_TREND}'[reported_date_utc], DESC) VAR _cnt = COUNTROWS(_pts) VAR _minD = MINX(_pts, '{T_TREND}'[reported_date_utc]) VAR _maxV = MAXX(_pts, [@v]) VAR _minV = MINX(_pts, [@v]) VAR _rng = MAX(1, _maxV - _minV) VAR _n = MAX(1, _cnt - 1) VAR _coords = CONCATENATEX(_pts, VAR _i = COUNTROWS(FILTER(_pts, '{T_TREND}'[reported_date_utc] < EARLIER('{T_TREND}'[reported_date_utc]))) VAR _x = ROUND(DIVIDE(_i, _n) * 116 + 2, 1) VAR _y = ROUND(28 - DIVIDE([@v] - _minV, _rng) * 22, 1) RETURN _x & \",\" & _y, \" \", '{T_TREND}'[reported_date_utc], ASC) RETURN IF(_cnt < 2, \"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 120 32'></svg>\", \"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 120 32'><polyline fill='none' stroke='%233984FF' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round' points='\" & _coords & \"'/></svg>\")", None, "ImageUrl"),
    (T_HEALTH, "Pipeline Architecture SVG", "VAR _feeds = [Healthy Feeds Count] & \"/\" & [Total Feeds Count] VAR _obs = FORMAT([Total Observations Logged], \"#,##0\") VAR _iocs = FORMAT([Unique Reported Indicators], \"#,##0\") VAR _kevs = FORMAT([Known Exploited Vulnerabilities], \"#,##0\") VAR _lat = FORMAT([Avg Collection Latency ms], \"#,##0\") & \"ms\" RETURN \"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1180 230'><rect width='1180' height='230' fill='%23121212' rx='8'/><path d='M255,44 C315,44 315,115 375,115' fill='none' stroke='%2322D3EE' stroke-width='2.5' stroke-opacity='0.75'/><path d='M255,115 C315,115 315,115 375,115' fill='none' stroke='%239B5CFF' stroke-width='2.5' stroke-opacity='0.75'/><path d='M255,186 C315,186 315,115 375,115' fill='none' stroke='%23FFB454' stroke-width='2.5' stroke-opacity='0.75'/><path d='M605,115 L695,115' fill='none' stroke='%2334D399' stroke-width='3'/><path d='M925,115 L1005,115' fill='none' stroke='%233984FF' stroke-width='3'/><rect x='25' y='18' width='230' height='52' rx='8' fill='%231C1C1E' stroke='%2322D3EE' stroke-opacity='0.6'/><text x='42' y='40' fill='%23F5F5F5' font-family='Segoe UI' font-size='13' font-weight='600'>URLhaus API</text><text x='42' y='58' fill='%2322D3EE' font-family='Segoe UI' font-size='11'>● Reachability &amp; Malicious URLs</text><rect x='25' y='89' width='230' height='52' rx='8' fill='%231C1C1E' stroke='%239B5CFF' stroke-opacity='0.6'/><text x='42' y='111' fill='%23F5F5F5' font-family='Segoe UI' font-size='13' font-weight='600'>ThreatFox API</text><text x='42' y='129' fill='%239B5CFF' font-family='Segoe UI' font-size='11'>● IOCs &amp; Malware Families</text><rect x='25' y='160' width='230' height='52' rx='8' fill='%231C1C1E' stroke='%23FFB454' stroke-opacity='0.6'/><text x='42' y='182' fill='%23F5F5F5' font-family='Segoe UI' font-size='13' font-weight='600'>CISA KEV Catalog</text><text x='42' y='200' fill='%23FFB454' font-family='Segoe UI' font-size='11'>● \" & _kevs & \" Exploited CVEs</text><rect x='375' y='62' width='230' height='106' rx='10' fill='%231C1C1E' stroke='%233984FF' stroke-width='1.5'/><text x='395' y='88' fill='%233984FF' font-family='Segoe UI' font-size='13' font-weight='700'>Python ETL + APScheduler</text><text x='395' y='110' fill='%23A1A1AA' font-family='Segoe UI' font-size='11'>• Pydantic &amp; Deduplication</text><text x='395' y='128' fill='%23A1A1AA' font-family='Segoe UI' font-size='11'>• Feeds Healthy: \" & _feeds & \"</text><text x='395' y='146' fill='%2334D399' font-family='Segoe UI' font-size='11'>• Avg Latency: \" & _lat & \"</text><rect x='695' y='62' width='230' height='106' rx='10' fill='%231C1C1E' stroke='%2334D399' stroke-width='1.5'/><text x='715' y='88' fill='%2334D399' font-family='Segoe UI' font-size='13' font-weight='700'>PostgreSQL 19 (:5433)</text><text x='715' y='110' fill='%23A1A1AA' font-family='Segoe UI' font-size='11'>• \" & _iocs & \" Unique IOCs</text><text x='715' y='128' fill='%23A1A1AA' font-family='Segoe UI' font-size='11'>• \" & _obs & \" Observations</text><text x='715' y='146' fill='%2338BDF8' font-family='Segoe UI' font-size='11'>• + FastAPI :8050 Supporting</text><rect x='1005' y='62' width='155' height='106' rx='10' fill='%231C1C1E' stroke='%239B5CFF' stroke-width='1.5'/><text x='1022' y='88' fill='%23F5F5F5' font-family='Segoe UI' font-size='13' font-weight='700'>Power BI</text><text x='1022' y='110' fill='%2338BDF8' font-family='Segoe UI' font-size='11'>• DirectQuery Mode</text><text x='1022' y='128' fill='%23A1A1AA' font-family='Segoe UI' font-size='11'>• Real-Time DAX</text><text x='1022' y='146' fill='%2334D399' font-family='Segoe UI' font-size='11'>• Read-Only Role</text></svg>\"", None, "ImageUrl"),
]

RELATIONSHIPS = [
    {"name": "rel_ioc_daily_to_date", "fromTable": T_TREND, "fromColumn": "reported_date_utc", "toTable": T_DATE, "toColumn": "full_date", "isActive": True, "crossFilteringBehavior": "OneDirection"},
    {"name": "rel_kev_to_date", "fromTable": T_KEV, "fromColumn": "date_added", "toTable": T_DATE, "toColumn": "full_date", "isActive": True, "crossFilteringBehavior": "OneDirection"},
    {"name": "rel_live_ioc_to_unique", "fromTable": T_LIVE, "fromColumn": "indicator_id", "toTable": T_UNIQ, "toColumn": "indicator_id", "isActive": True, "crossFilteringBehavior": "OneDirection"},
]


def main() -> None:
    measure_defs = []
    for tbl, name, expr, fmt in MEASURES:
        d: dict = {"tableName": tbl, "name": name, "expression": expr}
        if fmt:
            d["formatString"] = fmt
        measure_defs.append(d)

    calls = [
        ("tools/call", {"name": "connection_operations", "arguments": {"request": {"operation": "Connect", "connectionString": "data source=localhost:52405"}}}),
        ("tools/call", {"name": "relationship_operations", "arguments": {"request": {"operation": "Create", "definitions": RELATIONSHIPS}}}),
        ("tools/call", {"name": "measure_operations", "arguments": {"request": {"operation": "Create", "definitions": measure_defs}}}),
        ("tools/call", {"name": "dax_query_operations", "arguments": {"request": {"operation": "Execute", "query": 'EVALUATE ROW("Unique_IOCs", [Unique Reported Indicators], "Online_URLs", [Online Malicious URLs], "Malware_Families", [Distinct Malware Families], "KEV_CVEs", [Known Exploited Vulnerabilities], "Ransomware_KEVs", [Ransomware-Linked KEVs], "Observations", [Total Observations Logged], "Feed_Health", [Feed Health Summary])'}}}),
    ]
    res = run_mcp_calls(calls)
    for r in res:
        print(json.dumps(r, indent=2))


if __name__ == "__main__":
    main()
