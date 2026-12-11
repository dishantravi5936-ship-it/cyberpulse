<#
.SYNOPSIS
    Stop CyberPulse background scheduler and FastAPI processes cleanly.
#>
$Root = Split-Path -Parent $PSScriptRoot
$PidDir = Join-Path $Root "sandbox\pids"

foreach ($name in @("scheduler", "fastapi")) {
    $pidFile = Join-Path $PidDir "$name.pid"
    if (Test-Path $pidFile) {
        $procId = Get-Content $pidFile -ErrorAction SilentlyContinue
        if ($procId -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
            Stop-Process -Id $procId -Force
            Write-Host "[OK] Stopped $name (PID $procId)." -ForegroundColor Green
        } else {
            Write-Host "[INFO] $name (PID $procId) was not running." -ForegroundColor Yellow
        }
        Remove-Item -Force $pidFile
    } else {
        Write-Host "[INFO] No PID file for $name." -ForegroundColor Gray
    }
}
