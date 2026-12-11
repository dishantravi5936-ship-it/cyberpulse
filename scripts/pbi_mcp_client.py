"""Interactive stdio client for @microsoft/powerbi-modeling-mcp."""

from __future__ import annotations

import json
import subprocess
import sys


def run_mcp_calls(calls: list[tuple[str, dict]]) -> list[dict]:
    proc = subprocess.Popen(
        ["npx.cmd", "-y", "@microsoft/powerbi-modeling-mcp@latest", "--start", "--accepteula"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin and proc.stdout

    def send(obj: dict) -> None:
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def recv_id(target_id: int) -> dict:
        while True:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError("MCP server closed stdout unexpectedly")
            line = line.strip()
            if line.startswith("{"):
                msg = json.loads(line)
                if msg.get("id") == target_id:
                    return msg

    try:
        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "cyberpulse", "version": "0.2"},
            },
        })
        recv_id(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        results = []
        for idx, (method, params) in enumerate(calls, start=2):
            send({"jsonrpc": "2.0", "id": idx, "method": method, "params": params})
            results.append(recv_id(idx))
        return results
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    res = run_mcp_calls([("tools/list", {})])
    tools = res[0].get("result", {}).get("tools", [])
    print("MCP Tools:", [t["name"] for t in tools])
