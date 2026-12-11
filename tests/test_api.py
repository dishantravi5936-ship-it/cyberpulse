"""Tests for all CyberPulse V2 FastAPI read-only endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from cyberpulse.api import app


def test_api_endpoints_live_readonly() -> None:
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_summary = client.get("/api/summary")
    assert r_summary.status_code == 200
    summary = r_summary.json()
    assert summary["unique_indicators"] >= 20000
    assert summary["known_exploited_vulnerabilities"] >= 1815
    assert summary["current_online_malicious_urls"] >= 1

    r_feeds = client.get("/api/feed-status")
    assert r_feeds.status_code == 200
    assert len(r_feeds.json()) >= 3

    r_threats = client.get("/api/threats?source_code=urlhaus&limit=5&offset=0")
    assert r_threats.status_code == 200
    threats = r_threats.json()
    assert threats["limit"] == 5
    assert len(threats["items"]) == 5
    assert all("http://" not in item["defanged_value"] and "https://" not in item["defanged_value"] for item in threats["items"])

    r_trends = client.get("/api/analytics/trends?days=14")
    assert r_trends.status_code == 200
    trends = r_trends.json()
    assert trends["days_returned"] >= 1
    assert "anomaly_status" in trends["series"][0]

    r_malware = client.get("/api/analytics/malware?limit=5")
    assert r_malware.status_code == 200
    malware = r_malware.json()
    assert len(malware["items"]) == 5
    assert malware["items"][0]["concentration_rank"] == 1

    r_kev = client.get("/api/vulnerabilities?ransomware_only=true&limit=5")
    assert r_kev.status_code == 200
    kev = r_kev.json()
    assert len(kev["items"]) == 5
    assert all(item["known_ransomware_campaign_use"] == "Known" for item in kev["items"])

    r_docs = client.get("/docs")
    assert r_docs.status_code == 200
