<#
.SYNOPSIS
    Check CyberPulse PostgreSQL, FastAPI, and Scheduler health.
#>
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root "sandbox\.venv\Scripts\python.exe"
$PidDir = Join-Path $Root "sandbox\pids"

Write-Host "=== CyberPulse Health Check ===" -ForegroundColor Cyan
& $Py -m cyberpulse.cli --check-db

foreach ($name in @("scheduler", "fastapi")) {
    $pidFile = Join-Path $PidDir "$name.pid"
    $running = $false
    if (Test-Path $pidFile) {
        $p = Get-Content $pidFile -ErrorAction SilentlyContinue
        if ($p -and (Get-Process -Id $p -ErrorAction SilentlyContinue)) {
            Write-Host "Process ${name}: RUNNING (PID $p)" -ForegroundColor Green
            $running = $true
        }
    }
    if (-not $running) { Write-Host "Process ${name}: STOPPED" -ForegroundColor Yellow }
}

try {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:8050/health" -TimeoutSec 5
    $s = Invoke-RestMethod -Uri "http://127.0.0.1:8050/api/summary" -TimeoutSec 5
    Write-Host "FastAPI /health: $($h.status) | DB: $($h.database)" -ForegroundColor Green
    Write-Host "Summary: Unique IOCs=$($s.unique_indicators), Online URLs=$($s.current_online_malicious_urls), KEV CVEs=$($s.known_exploited_vulnerabilities)" -ForegroundColor Green
} catch {
    Write-Host "FastAPI http://127.0.0.1:8050 not reachable." -ForegroundColor Yellow
}
