"""Validate all V2 DAX measures against live Power BI Desktop on port 56265."""

from __future__ import annotations

import json
from scripts.pbi_mcp_client import run_mcp_calls

DAX = """
EVALUATE
ROW(
    "Unique_IOCs", [Unique Reported Indicators],
    "Online_URLs", [Online Malicious URLs],
    "Malware_Families", [Distinct Malware Families],
    "KEV_CVEs", [Known Exploited Vulnerabilities],
    "Ransomware_KEVs", [Ransomware-Linked KEVs],
    "Observations", [Total Observations Logged],
    "Feed_Health", [Feed Health Summary],
    "Top5_Malware_Share", [Top 5 Malware Share Pct],
    "Avg_Latency_ms", [Avg Collection Latency ms]
)
""".strip()


def main() -> None:
    inst = run_mcp_calls([("tools/call", {"name": "connection_operations", "arguments": {"request": {"operation": "ListLocalInstances"}}})])
    data = json.loads(inst[0]["result"]["content"][0]["text"])["data"]
    port = data[0]["port"]
    res = run_mcp_calls([
        ("tools/call", {"name": "connection_operations", "arguments": {"request": {"operation": "Connect", "connectionString": f"data source=localhost:{port}"}}}),
        ("tools/call", {"name": "dax_query_operations", "arguments": {"request": {"operation": "Execute", "query": DAX}}}),
    ])
    for r in res:
        print(json.dumps(r, indent=2))


if __name__ == "__main__":
    main()
