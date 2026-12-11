<#
.SYNOPSIS
    Start CyberPulse native services (APScheduler ETL + FastAPI) safely without duplicates.
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root "sandbox\.venv\Scripts\python.exe"
$Uvicorn = Join-Path $Root "sandbox\.venv\Scripts\uvicorn.exe"
$PidDir = Join-Path $Root "sandbox\pids"
$LogDir = Join-Path $Root "logs"
New-Item -ItemType Directory -Force -Path $PidDir, $LogDir | Out-Null

if (-not (Test-Path (Join-Path $Root ".env"))) {
    Write-Error "Missing $Root\.env. Run scripts\setup_env.py first."
}

Write-Host "[1/4] Verifying PostgreSQL connectivity..." -ForegroundColor Cyan
& $Py -m cyberpulse.cli --check-db
if ($LASTEXITCODE -ne 0) { exit 1 }

function Start-TrackedProcess($Name, $FilePath, $Arguments) {
    $PidFile = Join-Path $PidDir "$Name.pid"
    if (Test-Path $PidFile) {
        $oldPid = Get-Content $PidFile -ErrorAction SilentlyContinue
        if ($oldPid -and (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) {
            Write-Host "[SKIP] $Name already running (PID $oldPid)." -ForegroundColor Yellow
            return
        }
    }
    $outLog = Join-Path $LogDir "$Name.out.log"
    $errLog = Join-Path $LogDir "$Name.err.log"
    $proc = Start-Process -FilePath $FilePath -ArgumentList $Arguments -WorkingDirectory $Root `
        -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden -PassThru
    Set-Content -Path $PidFile -Value $proc.Id
    Write-Host "[OK] Started $Name (PID $($proc.Id))." -ForegroundColor Green
}

Write-Host "[2/4] Starting APScheduler live collector..." -ForegroundColor Cyan
Start-TrackedProcess "scheduler" $Py "-m cyberpulse.cli --schedule"

Write-Host "[3/4] Starting FastAPI server on http://127.0.0.1:8050 ..." -ForegroundColor Cyan
Start-TrackedProcess "fastapi" $Uvicorn "cyberpulse.api:app --host 127.0.0.1 --port 8050"

Start-Sleep -Seconds 3
Write-Host "[4/4] Verifying service health..." -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "check-health.ps1")
Write-Host "`nPower BI Report: $Root\powerbi\CyberPulse_Working.pbip" -ForegroundColor Cyan
