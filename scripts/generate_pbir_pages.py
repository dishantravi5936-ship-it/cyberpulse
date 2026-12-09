"""Generate clean, pixel-aligned 1920x1080 PBIR pages for CyberPulse."""

from __future__ import annotations

import json
from pathlib import Path

REPORT_DIR = Path(r"d:\cyberpulse\powerbi\CyberPulse.Report\definition\pages")

PAGES = [
    ("p1_command_centre", "Live Command Centre", True),
    ("p2_threat_malware", "Threat and Malware Intelligence", False),
    ("p3_global_infra", "Global Infrastructure Intelligence", False),
    ("p4_vulnerability", "Vulnerability Intelligence", False),
    ("p5_feed_health", "Live Feed and Data Health", True),
]


def _field_measure(entity: str, prop: str) -> dict:
    return {"Measure": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": prop}}


def _field_column(entity: str, prop: str) -> dict:
    return {"Column": {"Expression": {"SourceRef": {"Entity": entity}}, "Property": prop}}


def _card(name: str, x: int, y: int, w: int, h: int, entity: str, measure: str, title: str) -> dict:
    return {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/1.0.0/schema.json",
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w},
        "visual": {
            "visualType": "card",
            "query": {
                "queryState": {
                    "Values": {
                        "projections": [
                            {
                                "field": _field_measure(entity, measure),
                                "queryRef": f"{entity}.{measure}",
                                "nativeQueryRef": measure,
                            }
                        ]
                    }
                }
            },
            "visualContainerObjects": {
                "title": [{"properties": {"show": {"expr": {"Literal": {"Value": "true"}}}, "text": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]
            },
        },
    }


def _bar_chart(name: str, x: int, y: int, w: int, h: int, cat_entity: str, cat_col: str, val_entity: str, val_measure: str, title: str) -> dict:
    return {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/1.0.0/schema.json",
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w},
        "visual": {
            "visualType": "barChart",
            "query": {
                "queryState": {
                    "Category": {"projections": [{"field": _field_column(cat_entity, cat_col), "queryRef": f"{cat_entity}.{cat_col}", "nativeQueryRef": cat_col}]},
                    "Y": {"projections": [{"field": _field_measure(val_entity, val_measure), "queryRef": f"{val_entity}.{val_measure}", "nativeQueryRef": val_measure}]},
                }
            },
            "visualContainerObjects": {
                "title": [{"properties": {"show": {"expr": {"Literal": {"Value": "true"}}}, "text": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]
            },
        },
    }


def _line_chart(name: str, x: int, y: int, w: int, h: int, x_entity: str, x_col: str, y_entity: str, y_measure: str, title: str) -> dict:
    return {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/1.0.0/schema.json",
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w},
        "visual": {
            "visualType": "lineChart",
            "query": {
                "queryState": {
                    "Category": {"projections": [{"field": _field_column(x_entity, x_col), "queryRef": f"{x_entity}.{x_col}", "nativeQueryRef": x_col}]},
                    "Y": {"projections": [{"field": _field_measure(y_entity, y_measure), "queryRef": f"{y_entity}.{y_measure}", "nativeQueryRef": y_measure}]},
                }
            },
            "visualContainerObjects": {
                "title": [{"properties": {"show": {"expr": {"Literal": {"Value": "true"}}}, "text": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]
            },
        },
    }


def _slicer(name: str, x: int, y: int, w: int, h: int, entity: str, col: str, title: str) -> dict:
    return {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/1.0.0/schema.json",
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w},
        "visual": {
            "visualType": "slicer",
            "query": {
                "queryState": {
                    "Values": {"projections": [{"field": _field_column(entity, col), "queryRef": f"{entity}.{col}", "nativeQueryRef": col}]}
                }
            },
            "visualContainerObjects": {
                "title": [{"properties": {"show": {"expr": {"Literal": {"Value": "true"}}}, "text": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]
            },
        },
    }


def _table(name: str, x: int, y: int, w: int, h: int, cols: list[tuple[str, str]], title: str) -> dict:
    return {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/1.0.0/schema.json",
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w},
        "visual": {
            "visualType": "tableEx",
            "query": {
                "queryState": {
                    "Values": {
                        "projections": [
                            {"field": _field_column(e, c), "queryRef": f"{e}.{c}", "nativeQueryRef": c}
                            for e, c in cols
                        ]
                    }
                }
            },
            "visualContainerObjects": {
                "title": [{"properties": {"show": {"expr": {"Literal": {"Value": "true"}}}, "text": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]
            },
        },
    }


def _filled_map(name: str, x: int, y: int, w: int, h: int, title: str) -> dict:
    return {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/visualContainer/1.0.0/schema.json",
        "name": name,
        "position": {"x": x, "y": y, "z": 1000, "height": h, "width": w},
        "visual": {
            "visualType": "filledMap",
            "query": {
                "queryState": {
                    "Location": {"projections": [{"field": _field_column("vw_unique_indicators", "approx_infra_country"), "queryRef": "vw_unique_indicators.approx_infra_country", "nativeQueryRef": "approx_infra_country"}]},
                    "Color": {"projections": [{"field": _field_measure("_Measures", "Unique Reported Indicators"), "queryRef": "_Measures.Unique Reported Indicators", "nativeQueryRef": "Unique Reported Indicators"}]},
                }
            },
            "visualContainerObjects": {
                "title": [{"properties": {"show": {"expr": {"Literal": {"Value": "true"}}}, "text": {"expr": {"Literal": {"Value": f"'{title}'"}}}}}]
            },
        },
    }


def build_all() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    pages_meta = {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/pagesMetadata/1.0.0/schema.json",
        "pageOrder": [p[0] for p in PAGES],
        "activePageName": PAGES[0][0],
    }
    (REPORT_DIR / "pages.json").write_text(json.dumps(pages_meta, indent=2), encoding="utf-8")

    page_visuals = {
        "p1_command_centre": [
            _card("p1_kpi1", 24, 96, 355, 130, "_Measures", "Unique Reported Indicators", "Unique Reported Indicators"),
            _card("p1_kpi2", 399, 96, 355, 130, "_Measures", "Online Malicious URLs", "Online Malicious URLs"),
            _card("p1_kpi3", 774, 96, 355, 130, "_Measures", "Distinct Malware Families", "Distinct Malware Families"),
            _card("p1_kpi4", 1149, 96, 355, 130, "_Measures", "Known Exploited Vulnerabilities", "CISA KEV CVEs (Separate)"),
            _card("p1_kpi5", 1524, 96, 372, 130, "_Measures", "Last Successful Sync UTC", "Last Successful Sync (UTC)"),
            _slicer("p1_slicer_src", 24, 24, 420, 56, "vw_live_ioc_overview", "source_name", "Threat Feed"),
            _slicer("p1_slicer_date", 464, 24, 420, 56, "dim_date", "full_date", "Reported Date (UTC)"),
            _card("p1_health_badge", 1524, 24, 372, 56, "_Measures", "Feed Health Summary", "Pipeline Status"),
            _filled_map("p1_map", 24, 246, 920, 400, "Approx. Hosting Infrastructure (Not Attacker Location)"),
            _line_chart("p1_timeline", 964, 246, 932, 400, "dim_date", "full_date", "_Measures", "Daily Unique IOCs", "Daily Unique Reported IOCs (UTC)"),
            _bar_chart("p1_cat_bar", 24, 666, 610, 390, "vw_live_ioc_overview", "threat_category", "_Measures", "Unique Reported Indicators", "Indicators by Threat Category"),
            _bar_chart("p1_mal_bar", 654, 666, 610, 390, "vw_live_ioc_overview", "malware_family", "_Measures", "Unique Reported Indicators", "Top Malware Families"),
            _table("p1_kev_tbl", 1284, 666, 612, 390, [("vw_kev_vulnerability_summary", "cve_id"), ("vw_kev_vulnerability_summary", "vendor_project"), ("vw_kev_vulnerability_summary", "product"), ("vw_kev_vulnerability_summary", "date_added"), ("vw_kev_vulnerability_summary", "known_ransomware_campaign_use")], "Recent CISA KEV Additions"),
        ],
        "p2_threat_malware": [
            _card("p2_kpi1", 24, 24, 450, 120, "_Measures", "Distinct Malware Families", "Distinct Malware Families"),
            _card("p2_kpi2", 494, 24, 450, 120, "_Measures", "Avg Reported Confidence", "Avg ThreatFox Confidence (0-100)"),
            _card("p2_kpi3", 964, 24, 450, 120, "_Measures", "Rolling 7D Avg IOCs", "7-Day Rolling Avg IOCs"),
            _card("p2_kpi4", 1434, 24, 462, 120, "_Measures", "Reporting Spike Flag", "Anomaly Spike Status"),
            _bar_chart("p2_mal_rank", 24, 164, 920, 440, "vw_live_ioc_overview", "malware_family", "_Measures", "Unique Reported Indicators", "Malware Family Rankings"),
            _line_chart("p2_hist_trend", 964, 164, 932, 440, "dim_date", "full_date", "_Measures", "Rolling 7D Avg IOCs", "7-Day Rolling Average IOC Trend"),
            _bar_chart("p2_ioc_type", 24, 624, 920, 432, "vw_live_ioc_overview", "indicator_type", "_Measures", "Unique Reported Indicators", "Indicators by Type"),
            _table("p2_ioc_tbl", 964, 624, 932, 432, [("vw_live_ioc_overview", "defanged_value"), ("vw_live_ioc_overview", "indicator_type"), ("vw_live_ioc_overview", "malware_family"), ("vw_live_ioc_overview", "confidence_level"), ("vw_live_ioc_overview", "current_url_status")], "Defanged Indicator Stream"),
        ],
        "p3_global_infra": [
            _card("p3_kpi1", 24, 24, 600, 120, "_Measures", "GeoIP Coverage Pct", "GeoIP Infrastructure Coverage %"),
            _card("p3_kpi2", 644, 24, 600, 120, "_Measures", "Unique Reported Indicators", "Unique Reported Indicators"),
            _card("p3_kpi3", 1264, 24, 632, 120, "_Measures", "Total Observations Logged", "Total Observations Logged"),
            _filled_map("p3_world_map", 24, 164, 1180, 892, "Approximate Hosting Infrastructure Geography (GeoIP2 Optional)"),
            _bar_chart("p3_country_bar", 1224, 164, 672, 436, "vw_unique_indicators", "approx_infra_country", "_Measures", "Unique Reported Indicators", "Top Hosting Countries (Includes Unknown)"),
            _bar_chart("p3_asn_bar", 1224, 620, 672, 436, "vw_unique_indicators", "approx_infra_asn_org", "_Measures", "Unique Reported Indicators", "Top Hosting ASNs"),
        ],
        "p4_vulnerability": [
            _card("p4_kpi1", 24, 24, 450, 120, "_Measures", "Known Exploited Vulnerabilities", "Known Exploited Vulnerabilities (CISA KEV)"),
            _card("p4_kpi2", 494, 24, 450, 120, "_Measures", "Ransomware-Linked KEVs", "Ransomware-Linked KEVs"),
            _card("p4_kpi3", 964, 24, 450, 120, "_Measures", "Pct Ransomware KEVs", "% Ransomware-Associated"),
            _card("p4_kpi4", 1434, 24, 462, 120, "_Measures", "Distinct Affected Vendors", "Distinct Affected Vendors"),
            _line_chart("p4_kev_trend", 24, 164, 920, 420, "vw_kev_vulnerability_summary", "date_added", "_Measures", "Known Exploited Vulnerabilities", "CISA KEV Additions Over Time"),
            _bar_chart("p4_vendor_bar", 964, 164, 932, 420, "vw_kev_vulnerability_summary", "vendor_project", "_Measures", "Known Exploited Vulnerabilities", "Top Affected Vendors"),
            _bar_chart("p4_product_bar", 24, 604, 720, 452, "vw_kev_vulnerability_summary", "product", "_Measures", "Known Exploited Vulnerabilities", "Top Affected Products"),
            _table("p4_kev_detail", 764, 604, 1132, 452, [("vw_kev_vulnerability_summary", "cve_id"), ("vw_kev_vulnerability_summary", "vendor_project"), ("vw_kev_vulnerability_summary", "product"), ("vw_kev_vulnerability_summary", "vulnerability_name"), ("vw_kev_vulnerability_summary", "date_added"), ("vw_kev_vulnerability_summary", "due_date"), ("vw_kev_vulnerability_summary", "known_ransomware_campaign_use")], "Exploited Vulnerability Catalog"),
        ],
        "p5_feed_health": [
            _card("p5_kpi1", 24, 24, 600, 120, "_Measures", "Feed Health Summary", "Overall Feed Health"),
            _card("p5_kpi2", 644, 24, 600, 120, "_Measures", "Last Successful Sync UTC", "Latest Successful Collection (UTC)"),
            _card("p5_kpi3", 1264, 24, 632, 120, "_Measures", "Total Observations Logged", "Total Observations Logged"),
            _table("p5_health_tbl", 24, 164, 1872, 892, [("vw_pipeline_health_latest", "source_name"), ("vw_pipeline_health_latest", "last_run_status"), ("vw_pipeline_health_latest", "last_successful_sync_utc"), ("vw_pipeline_health_latest", "records_received"), ("vw_pipeline_health_latest", "records_inserted"), ("vw_pipeline_health_latest", "records_updated"), ("vw_pipeline_health_latest", "records_rejected"), ("vw_pipeline_health_latest", "duration_ms"), ("vw_pipeline_health_latest", "error_message")], "Feed Connectivity, Latency & Collection Audit"),
        ],
    }

    for page_id, display_name, enable_apr in PAGES:
        p_dir = REPORT_DIR / page_id
        v_dir = p_dir / "visuals"
        v_dir.mkdir(parents=True, exist_ok=True)
        page_obj: dict = {
            "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/page/1.0.0/schema.json",
            "name": page_id,
            "displayName": display_name,
            "displayOption": "FitToPage",
            "height": 1080,
            "width": 1920,
        }
        if enable_apr:
            page_obj["pageBinding"] = {"type": "Default"}
            page_obj["objects"] = {
                "autoPageRefresh": [
                    {
                        "properties": {
                            "enabled": {"expr": {"Literal": {"Value": "true"}}},
                            "refreshType": {"expr": {"Literal": {"Value": "'FixedInterval'"}}},
                            "duration": {"expr": {"Literal": {"Value": "60L"}}},
                        }
                    }
                ]
            }
        (p_dir / "page.json").write_text(json.dumps(page_obj, indent=2), encoding="utf-8")

        for vis in page_visuals[page_id]:
            vis_dir = v_dir / vis["name"]
            vis_dir.mkdir(parents=True, exist_ok=True)
            (vis_dir / "visual.json").write_text(json.dumps(vis, indent=2), encoding="utf-8")

    print(f"Generated {len(PAGES)} PBIR pages in {REPORT_DIR}")


if __name__ == "__main__":
    build_all()
