"""Generate CyberPulse Eclipse 5-page 1920x1080 PBIR Command Centre into CyberPulse_Working.Report."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

REPORT_DIR = Path(r"d:\cyberpulse\powerbi\CyberPulse_Working.Report\definition\pages")
PAGE_SCHEMA = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/2.1.0/schema.json"
VISUAL_SCHEMA = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/2.15.0/schema.json"

T_LIVE = "public vw_live_ioc_overview"
T_UNIQ = "public vw_unique_indicators"
T_TREND = "public vw_ioc_daily_trend"
T_KEV = "public vw_kev_vulnerability_summary"
T_HEALTH = "public vw_pipeline_health_latest"
T_DATE = "public dim_date"
T_TSTATS = "public vw_ioc_temporal_stats"
T_HEAT = "public vw_ioc_hourly_heatmap"
T_PARETO = "public vw_malware_pareto"
T_CATMAT = "public vw_threat_category_matrix"
T_KEVVP = "public vw_kev_vendor_product_analytics"
T_GEO = "public vw_infra_geo_coverage"
T_HIST = "public vw_source_collection_history"

PAGES = [
    ("f8637449593969cfc9f2", "Live Command Centre", True),
    ("p2_threat_malware", "Threat & Malware Intelligence", False),
    ("p3_global_infra", "Infrastructure Intelligence", False),
    ("p4_vulnerability", "Vulnerability Intelligence", False),
    ("p5_feed_health", "Live Feed & Data Health", True),
]


def _m(entity: str, prop: str) -> dict:
    return {"Measure": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": prop}}


def _c(entity: str, prop: str) -> dict:
    return {"Column": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": prop}}


def _proj_m(entity: str, prop: str) -> dict:
    return {"field": _m(entity, prop), "queryRef": f"{entity}.{prop}", "nativeQueryRef": prop}


def _proj_c(entity: str, prop: str) -> dict:
    return {"field": _c(entity, prop), "queryRef": f"{entity}.{prop}", "nativeQueryRef": prop}


def _proj_agg(entity: str, prop: str, func: int = 0) -> dict:
    return {
        "field": {"Aggregation": {"Expression": _c(entity, prop), "Function": func}},
        "queryRef": f"Sum({entity}.{prop})",
        "nativeQueryRef": f"Sum of {prop}",
    }


def _title_obj(title: str) -> dict:
    return {
        "title": [
            {
                "properties": {
                    "show": {"expr": {"Literal": {"Value": "true"}}},
                    "text": {"expr": {"Literal": {"Value": f"'{title}'"}}},
                }
            }
        ]
    }


def _no_title_obj() -> dict:
    return {"title": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}]}


def _textbox(name: str, x: int, y: int, w: int, h: int, runs: list[dict], bg_off: bool = True) -> dict:
    vco: dict = {}
    if bg_off:
        vco["background"] = [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}]
        vco["border"] = [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}]
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "textbox",
            "objects": {"general": [{"properties": {"paragraphs": [{"textRuns": runs}]}}]},
            "visualContainerObjects": vco,
            "drillFilterOtherVisuals": True,
        },
    }


def _page_nav(name: str, x: int, y: int, w: int, h: int) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "pageNavigator",
            "visualContainerObjects": {
                "background": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}],
                "border": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}],
            },
            "drillFilterOtherVisuals": False,
        },
    }


def _brand_header(prefix: str, page_title: str, page_subtitle: str) -> list[dict]:
    return [
        _textbox(
            f"{prefix}_brand",
            24,
            10,
            245,
            48,
            [
                {"value": "CYBERPULSE", "textStyle": {"fontWeight": "bold", "fontSize": "14pt", "color": "#F5F5F5"}},
                {"value": "\nECLIPSE INTELLIGENCE", "textStyle": {"fontSize": "8pt", "color": "#3984FF"}},
            ],
        ),
        _page_nav(f"{prefix}_nav", 280, 12, 880, 44),
        {
            "$schema": VISUAL_SCHEMA,
            "name": f"{prefix}_live_sync",
            "position": {"x": 1180, "y": 12, "z": 1000, "height": 44, "width": 520, "tabOrder": 1000},
            "visual": {
                "visualType": "card",
                "query": {"queryState": {"Values": {"projections": [_proj_m(T_HEALTH, "Live Sync Status Text")]}}},
                "objects": {
                    "labels": [{"properties": {"fontSize": {"expr": {"Literal": {"Value": "10D"}}}, "color": {"solid": {"color": {"expr": {"Literal": {"Value": "'#34D399'"}}}}}}}],
                    "categoryLabels": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}],
                },
                "visualContainerObjects": _no_title_obj(),
                "drillFilterOtherVisuals": False,
            },
        },
        _textbox(
            f"{prefix}_mode_badge",
            1716,
            12,
            180,
            44,
            [{"value": "Intel Command", "textStyle": {"fontWeight": "bold", "fontSize": "10pt", "color": "#F5F5F5"}}],
            bg_off=False,
        ),
        _textbox(
            f"{prefix}_page_title",
            24,
            68,
            960,
            54,
            [
                {"value": page_title, "textStyle": {"fontWeight": "bold", "fontSize": "18pt", "color": "#F5F5F5"}},
                {"value": f"\n{page_subtitle}", "textStyle": {"fontSize": "9.5pt", "color": "#A1A1AA"}},
            ],
        ),
    ]


def _compact_card(name: str, x: int, y: int, w: int, h: int, entity: str, measure: str, title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "card",
            "query": {"queryState": {"Values": {"projections": [_proj_m(entity, measure)]}}},
            "objects": {
                "labels": [{"properties": {"labelDisplayUnits": {"expr": {"Literal": {"Value": "1D"}}}, "fontSize": {"expr": {"Literal": {"Value": "12D"}}}}}],
                "categoryLabels": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}],
            },
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _card(name: str, x: int, y: int, w: int, h: int, entity: str, measure: str, title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "card",
            "query": {"queryState": {"Values": {"projections": [_proj_m(entity, measure)]}}},
            "objects": {
                "labels": [{"properties": {"labelDisplayUnits": {"expr": {"Literal": {"Value": "1D"}}}, "fontSize": {"expr": {"Literal": {"Value": "28D"}}}}}]
            },
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _slicer(name: str, x: int, y: int, w: int, h: int, entity: str, col: str, title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "slicer",
            "query": {"queryState": {"Values": {"projections": [_proj_c(entity, col)]}}},
            "objects": {"data": [{"properties": {"mode": {"expr": {"Literal": {"Value": "'Dropdown'"}}}}}]},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _donut(name: str, x: int, y: int, w: int, h: int, cat_e: str, cat_c: str, val_e: str, val_m: str, title: str, is_col: bool = False) -> dict:
    y_proj = _proj_agg(val_e, val_m) if is_col else _proj_m(val_e, val_m)
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "donutChart",
            "query": {"queryState": {"Category": {"projections": [_proj_c(cat_e, cat_c)]}, "Y": {"projections": [y_proj]}}},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _treemap(name: str, x: int, y: int, w: int, h: int, grp_e: str, grp_c: str, val_e: str, val_m: str, title: str, is_col: bool = False) -> dict:
    v_proj = _proj_agg(val_e, val_m) if is_col else _proj_m(val_e, val_m)
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "treemap",
            "query": {"queryState": {"Group": {"projections": [_proj_c(grp_e, grp_c)]}, "Values": {"projections": [v_proj]}}},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _area(name: str, x: int, y: int, w: int, h: int, x_e: str, x_c: str, y_projs: list[dict], title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "areaChart",
            "query": {"queryState": {"Category": {"projections": [_proj_c(x_e, x_c)]}, "Y": {"projections": y_projs}}},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _combo_pareto(name: str, x: int, y: int, w: int, h: int, title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "lineClusteredColumnComboChart",
            "query": {
                "queryState": {
                    "Category": {"projections": [_proj_c(T_PARETO, "malware_family")]},
                    "Y": {"projections": [_proj_agg(T_PARETO, "unique_indicators")]},
                    "Y2": {"projections": [_proj_agg(T_PARETO, "cumulative_pct", func=4)]},
                }
            },
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _matrix(name: str, x: int, y: int, w: int, h: int, rows: list[tuple[str, str]], cols: list[tuple[str, str]], vals: list[dict], title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "pivotTable",
            "query": {
                "queryState": {
                    "Rows": {"projections": [_proj_c(e, c) for e, c in rows]},
                    "Columns": {"projections": [_proj_c(e, c) for e, c in cols]},
                    "Values": {"projections": vals},
                }
            },
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _col_chart(name: str, x: int, y: int, w: int, h: int, cat_e: str, cat_c: str, y_projs: list[dict], title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "clusteredColumnChart",
            "query": {"queryState": {"Category": {"projections": [_proj_c(cat_e, cat_c)]}, "Y": {"projections": y_projs}}},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _bar_chart(name: str, x: int, y: int, w: int, h: int, cat_e: str, cat_c: str, y_projs: list[dict], title: str, sort_desc_col: tuple[str, str] | None = None) -> dict:
    query: dict = {"queryState": {"Category": {"projections": [_proj_c(cat_e, cat_c)]}, "Y": {"projections": y_projs}}}
    if sort_desc_col:
        query["sortDefinition"] = {
            "sort": [{"field": {"Aggregation": {"Expression": _c(sort_desc_col[0], sort_desc_col[1]), "Function": 0}}, "direction": "Descending"}],
            "isDefaultSort": False,
        }
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "clusteredBarChart",
            "query": query,
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def _stacked_100_bar(name: str, x: int, y: int, w: int, h: int, leg_e: str, leg_c: str, val_e: str, val_m: str, title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "hundredPercentStackedBarChart",
            "query": {"queryState": {"Series": {"projections": [_proj_c(leg_e, leg_c)]}, "Y": {"projections": [_proj_m(val_e, val_m)]}}},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


DENEB_DIR = Path(r"d:\cyberpulse\design\deneb")
DENEB_GUID = "deneb7E15AEF80B9E4D4F8E12924291ECE89A"


def _deneb(name: str, x: int, y: int, w: int, h: int, spec_filename: str, projections: list[dict], title: str, provider: str = "vegaLite") -> dict:
    spec_obj = json.loads((DENEB_DIR / spec_filename).read_text(encoding="utf-8"))
    spec_str = json.dumps(spec_obj, separators=(",", ":"))
    lit_spec = "'" + spec_str.replace("'", "''") + "'"
    vco = _title_obj(title) if title else {
        **_no_title_obj(),
        "background": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}],
        "border": [{"properties": {"show": {"expr": {"Literal": {"Value": "false"}}}}}],
    }
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 2000 if not title else 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": DENEB_GUID,
            "query": {"queryState": {"dataset": {"projections": projections}}},
            "objects": {
                "vega": [
                    {
                        "properties": {
                            "provider": {"expr": {"Literal": {"Value": f"'{provider}'"}}},
                            "jsonSpec": {"expr": {"Literal": {"Value": lit_spec}}},
                            "jsonConfig": {"expr": {"Literal": {"Value": "'{}'"}}},
                            "renderMode": {"expr": {"Literal": {"Value": "'svg'"}}},
                            "enableTooltips": {"expr": {"Literal": {"Value": "true"}}},
                        }
                    }
                ]
            },
            "visualContainerObjects": vco,
            "drillFilterOtherVisuals": True,
        },
    }


def _table(name: str, x: int, y: int, w: int, h: int, projections: list[dict], title: str) -> dict:
    return {
        "$schema": VISUAL_SCHEMA,
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w, "tabOrder": 1000},
        "visual": {
            "visualType": "tableEx",
            "query": {"queryState": {"Values": {"projections": projections}}},
            "visualContainerObjects": _title_obj(title) if title else _no_title_obj(),
            "drillFilterOtherVisuals": True,
        },
    }


def build_all() -> None:
    if REPORT_DIR.exists():
        for child in REPORT_DIR.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    pages_meta = {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/pagesMetadata/1.1.0/schema.json",
        "pageOrder": [p[0] for p in PAGES],
        "activePageName": PAGES[0][0],
    }
    (REPORT_DIR / "pages.json").write_text(json.dumps(pages_meta, indent=2), encoding="utf-8")

    page_visuals = {
        "f8637449593969cfc9f2": [
            *_brand_header("p1", "Live Command Centre", "Real-time threat landscape, active indicators, and operational telemetry"),
            _slicer("p1_slicer_date", 1220, 68, 280, 54, T_DATE, "full_date", "Date Filter (UTC)"),
            _slicer("p1_slicer_src", 1516, 68, 220, 54, T_LIVE, "source_name", "Threat Source"),
            _compact_card("p1_kpi_health", 1752, 68, 144, 54, T_HEALTH, "Feed Health Summary", "Feeds"),
            # 4-KPI Strip
            _card("p1_kpi1", 24, 134, 452, 118, T_LIVE, "Unique Reported Indicators", "Unique Indicators"),
            _deneb("p1_kpi1_spark", 344, 198, 120, 46, "p1_sparkline.vg.json", [_proj_c(T_TSTATS, "reported_date_utc"), _proj_c(T_TSTATS, "daily_unique_iocs")], "", provider="vegaLite"),
            _card("p1_kpi2", 494, 134, 452, 118, T_LIVE, "Online Malicious URLs", "Online Malicious URLs"),
            _card("p1_kpi3", 964, 134, 452, 118, T_KEV, "Known Exploited Vulnerabilities", "Exploited Vulnerabilities (CISA KEV)"),
            _card("p1_kpi4", 1434, 134, 462, 118, T_LIVE, "Distinct Malware Families", "Malware Families"),
            # Main Canvas
            _deneb("p1_area", 24, 268, 1256, 412, "p1_gradient_activity.vg.json", [_proj_c(T_TSTATS, "reported_date_utc"), _proj_c(T_TSTATS, "daily_unique_iocs"), _proj_c(T_TSTATS, "moving_avg_7d")], "7-Day Threat Activity & Volatility Trend", provider="vegaLite"),
            _donut("p1_donut", 1300, 268, 596, 280, T_LIVE, "threat_category", T_LIVE, "Unique Reported Indicators", "Threat Category Distribution"),
            _deneb("p1_feed_strip", 24, 696, 1256, 360, "p1_source_health.vg.json", [_proj_c(T_HIST, "source_code"), _proj_c(T_HIST, "source_name"), _proj_c(T_HIST, "source_role"), _proj_c(T_HIST, "poll_interval_seconds"), _proj_c(T_HIST, "run_status"), _proj_c(T_HIST, "health_status"), _proj_c(T_HIST, "records_received"), _proj_c(T_HIST, "records_inserted"), _proj_c(T_HIST, "records_updated"), _proj_c(T_HIST, "duration_sec"), _proj_c(T_HIST, "last_successful_sync_utc"), _proj_c(T_HIST, "elapsed_seconds"), _proj_c(T_HIST, "run_seq"), _proj_c(T_HIST, "is_latest")], "Operational Source Health & Sync Status", provider="vega"),
            _deneb("p1_heatmap", 1300, 564, 596, 340, "p1_temporal_heatmap.vg.json", [_proj_c(T_HEAT, "day_short_name"), _proj_c(T_HEAT, "hour_utc"), _proj_c(T_HEAT, "unique_indicators")], "Temporal Activity Heatmap (UTC)", provider="vegaLite"),
            _card("p1_telemetry", 1300, 920, 596, 136, T_HEALTH, "Avg Collection Latency ms", "Active Command Telemetry — Avg Latency (ms)"),
        ],
        "p2_threat_malware": [
            *_brand_header("p2", "Threat & Malware Intelligence", "Malware family taxonomy, indicator density, and emerging strains"),
            _slicer("p2_slicer_cat", 1220, 68, 220, 54, T_LIVE, "threat_category", "Threat Category"),
            _slicer("p2_slicer_type", 1456, 68, 220, 54, T_LIVE, "indicator_type", "Indicator Type"),
            _slicer("p2_slicer_fam", 1692, 68, 204, 54, T_PARETO, "malware_family", "Malware Family"),
            # 3+1 KPI Strip
            _card("p2_kpi1", 24, 134, 452, 118, T_LIVE, "Distinct Malware Families", "Distinct Malware Families"),
            _card("p2_kpi2", 494, 134, 452, 118, T_LIVE, "Avg Reported Confidence", "Average ThreatFox Confidence"),
            _card("p2_kpi3", 964, 134, 452, 118, T_PARETO, "Top 5 Malware Share Pct", "Top 5 Malware Share %"),
            _card("p2_kpi4", 1434, 134, 462, 118, T_TSTATS, "Latest PoP Change Pct", "Day-over-Day Change %"),
            # Main Left Constellation + Right Stack
            _deneb("p2_constellation", 24, 268, 1180, 788, "p2_bubble_constellation.vg.json", [_proj_c(T_PARETO, "malware_family"), _proj_c(T_PARETO, "concentration_rank"), _proj_c(T_PARETO, "unique_indicators"), _proj_c(T_PARETO, "pct_of_total")], "Malware Family Proportional Bubble Constellation", provider="vega"),
            _deneb("p2_pareto", 1224, 268, 672, 268, "p2_pareto_concentration.vg.json", [_proj_c(T_PARETO, "malware_family"), _proj_c(T_PARETO, "concentration_rank"), _proj_c(T_PARETO, "unique_indicators"), _proj_c(T_PARETO, "pct_of_total"), _proj_c(T_PARETO, "cumulative_pct")], "Pareto Concentration: Cumulative Indicator Volume", provider="vegaLite"),
            _table("p2_emerging", 1224, 552, 672, 244, [_proj_c(T_PARETO, "emerging_rank"), _proj_c(T_PARETO, "malware_family"), _proj_c(T_PARETO, "recent_48h_indicators"), _proj_c(T_PARETO, "unique_indicators"), _proj_c(T_PARETO, "avg_confidence")], "Emerging Malware Strains (48h Velocity)"),
            _matrix("p2_cat_mat", 1224, 812, 672, 244, [(T_CATMAT, "threat_category")], [(T_CATMAT, "source_code")], [_proj_agg(T_CATMAT, "unique_indicators")], "Source vs. Threat Category Distribution Matrix"),
        ],
        "p3_global_infra": [
            *_brand_header("p3", "Infrastructure Intelligence", "Malicious hosting, indicator composition, URL reachability & honest GeoIP coverage"),
            _slicer("p3_slicer_type", 1280, 68, 300, 54, T_LIVE, "indicator_type", "Indicator Type"),
            _slicer("p3_slicer_status", 1596, 68, 300, 54, T_LIVE, "current_url_status", "URL Status"),
            # 4-KPI Strip
            _card("p3_kpi1", 24, 134, 452, 118, T_LIVE, "Unique Reported Indicators", "Unique Infrastructure Indicators"),
            _card("p3_kpi2", 494, 134, 452, 118, T_LIVE, "Online Malicious URLs", "Online Malicious URLs"),
            _card("p3_kpi3", 964, 134, 452, 118, T_LIVE, "Pct Online URLs", "% URLs Currently Online"),
            _card("p3_kpi4", 1434, 134, 462, 118, T_UNIQ, "GeoIP Coverage Pct", "GeoIP Coverage % (Unenriched)"),
            # Left Sankey Container + Right Stack
            _deneb("p3_sankey", 24, 268, 1180, 788, "p3_sankey_flow.vg.json", [_proj_c(T_CATMAT, "source_name"), _proj_c(T_CATMAT, "indicator_type"), _proj_c(T_CATMAT, "threat_category"), _proj_c(T_CATMAT, "unique_indicators")], "Infrastructure Ingestion & Classification Flow", provider="vega"),
            _donut("p3_type_donut", 1224, 268, 672, 268, T_CATMAT, "indicator_type", T_CATMAT, "unique_indicators", "Indicator Type Composition", is_col=True),
            _stacked_100_bar("p3_url_status", 1224, 552, 672, 224, T_LIVE, "current_url_status", T_LIVE, "URL Indicator Count", "URL Response Status Distribution (URLs Only)"),
            _table("p3_geo_tbl", 1224, 792, 672, 264, [_proj_c(T_GEO, "approx_infra_country"), _proj_c(T_GEO, "approx_infra_asn_org"), _proj_c(T_GEO, "geo_source"), _proj_c(T_GEO, "unique_indicators"), _proj_c(T_GEO, "pct_of_indicators")], "Infrastructure Geography & Unknown Exposure"),
        ],
        "p4_vulnerability": [
            *_brand_header("p4", "Vulnerability Intelligence", "CISA Known Exploited Vulnerabilities (KEV) — Strictly Separate from IOCs"),
            _slicer("p4_slicer_vendor", 1280, 68, 300, 54, T_KEV, "vendor_project", "Vendor / Project"),
            _slicer("p4_slicer_ransom", 1596, 68, 300, 54, T_KEV, "known_ransomware_campaign_use", "Ransomware Status"),
            # 4-KPI Strip
            _card("p4_kpi1", 24, 134, 452, 118, T_KEV, "Known Exploited Vulnerabilities", "Known Exploited Vulnerabilities"),
            _card("p4_kpi2", 494, 134, 452, 118, T_KEV, "Ransomware-Linked KEVs", "Ransomware-Associated CVEs"),
            _card("p4_kpi3", 964, 134, 452, 118, T_KEV, "Pct Ransomware KEVs", "Ransomware Share %"),
            _card("p4_kpi4", 1434, 134, 462, 118, T_KEVVP, "Past-Due KEV Count", "Past Federal Due Date (FCEB)"),
            # Top Timeline + Bottom 3 Panels
            _deneb("p4_timeline", 24, 268, 1872, 376, "p4_kev_timeline.vg.json", [_proj_c(T_KEV, "date_added"), _proj_c(T_KEV, "cve_id"), _proj_c(T_KEV, "known_ransomware_campaign_use")], "CISA KEV Vulnerability Ingress Timeline", provider="vegaLite"),
            _bar_chart("p4_vendors", 24, 660, 560, 396, T_KEVVP, "vendor_project", [_proj_agg(T_KEVVP, "total_cves")], "Vendor & Product Concentration (Top Vendors)", sort_desc_col=(T_KEVVP, "total_cves")),
            _donut("p4_ransom_donut", 604, 660, 440, 396, T_KEV, "known_ransomware_campaign_use", T_KEV, "Known Exploited Vulnerabilities", "Ransomware Association Breakdown"),
            _table("p4_kev_detail", 1064, 660, 832, 396, [_proj_c(T_KEV, "cve_id"), _proj_c(T_KEV, "vendor_project"), _proj_c(T_KEV, "product"), _proj_c(T_KEV, "date_added"), _proj_c(T_KEV, "due_date"), _proj_c(T_KEV, "known_ransomware_campaign_use")], "CISA KEV Active Exploited Records"),
        ],
        "p5_feed_health": [
            *_brand_header("p5", "Live Feed & Data Health", "Data pipeline telemetry, ingestion status, and collection health"),
            _compact_card("p5_kpi_sync", 1434, 68, 462, 54, T_HEALTH, "Live Sync Status Text", ""),
            # 4-KPI Strip
            _card("p5_kpi1", 24, 134, 452, 118, T_HEALTH, "Feed Health Summary", "Operational Feeds"),
            _card("p5_kpi2", 494, 134, 452, 118, T_HEALTH, "Feed Success Rate Pct", "Collection Success Rate"),
            _card("p5_kpi3", 964, 134, 452, 118, T_HEALTH, "Avg Collection Latency ms", "Average Collection Latency (ms)"),
            _card("p5_kpi4", 1434, 134, 462, 118, T_UNIQ, "Total Observations Logged", "Total Observations Logged"),
            # End-to-End Live Threat Data Pipeline Deneb Vega
            _deneb("p5_arch_svg", 24, 268, 1872, 300, "p5_pipeline_arch.vg.json", [_proj_c(T_HEALTH, "source_code"), _proj_c(T_HEALTH, "source_name"), _proj_c(T_HEALTH, "last_run_status"), _proj_c(T_HEALTH, "records_received"), _proj_c(T_HEALTH, "records_inserted"), _proj_c(T_HEALTH, "duration_ms")], "End-to-End Live Threat Data Pipeline", provider="vega"),
            # Bottom 3 Panels
            _col_chart("p5_vol_col", 24, 584, 580, 472, T_HEALTH, "source_code", [_proj_agg(T_HEALTH, "records_received"), _proj_agg(T_HEALTH, "records_inserted"), _proj_agg(T_HEALTH, "records_updated")], "Deduplication: Received vs Inserted vs Updated"),
            _bar_chart("p5_lat_bar", 624, 584, 500, 472, T_HEALTH, "source_code", [_proj_agg(T_HEALTH, "duration_ms", func=1)], "Source Freshness & Collection Latency (ms)"),
            _table("p5_health_tbl", 1144, 584, 752, 472, [_proj_c(T_HEALTH, "source_name"), _proj_c(T_HEALTH, "last_run_status"), _proj_c(T_HEALTH, "records_received"), _proj_c(T_HEALTH, "records_inserted"), _proj_c(T_HEALTH, "records_updated"), _proj_c(T_HEALTH, "duration_ms"), _proj_c(T_HEALTH, "last_successful_sync_utc")], "Collection Audit Log"),
        ],
    }

    for page_id, display_name, _enable_apr in PAGES:
        p_dir = REPORT_DIR / page_id
        v_dir = p_dir / "visuals"
        v_dir.mkdir(parents=True, exist_ok=True)
        page_obj: dict = {
            "$schema": PAGE_SCHEMA,
            "name": page_id,
            "displayName": display_name,
            "displayOption": "FitToPage",
            "height": 1080,
            "width": 1920,
        }
        (p_dir / "page.json").write_text(json.dumps(page_obj, indent=2), encoding="utf-8")

        for vis in page_visuals[page_id]:
            vis_dir = v_dir / vis["name"]
            vis_dir.mkdir(parents=True, exist_ok=True)
            (vis_dir / "visual.json").write_text(json.dumps(vis, indent=2), encoding="utf-8")

    print(f"Generated {len(PAGES)} Eclipse PBIR pages in {REPORT_DIR}")


if __name__ == "__main__":
    build_all()
