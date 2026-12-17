<#
.SYNOPSIS
Start AegisTwin (FastAPI backend + local Document Service + React Obsidian frontend) on Windows.
.PARAMETER Mode
Execution mode: "fixture" (completely offline) or "firebase" (Live Firebase Spark). Defaults to current .env mode or "fixture".
.PARAMETER DryRun
In firebase mode, keep AEGIS_DRY_RUN=true (fail-closed guard).
#>
param(
    [ValidateSet("fixture", "firebase", "")]
    [string]$Mode = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Py = Join-Path $Root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $Py)) {
    throw "Backend virtual environment not found at $Py. Run: python scripts/setup_local.py"
}
if (-not (Test-Path (Join-Path $Root "frontend\node_modules"))) {
    throw "Frontend dependencies not installed. Run: python scripts/setup_local.py"
}

if ($Mode -eq "fixture") {
    & $Py "scripts\configure_firebase.py" --mode fixture
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:AEGIS_OPERATOR_SECRET = 'op-DldLjUKKH8eOutJfQ3QbNzwhO0q-Nqw_'
} elseif ($Mode -eq "firebase") {
    if ($DryRun) {
        & $Py "scripts\configure_firebase.py" --mode firebase --dry-run
    } else {
        & $Py "scripts\configure_firebase.py" --mode firebase
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} elseif (-not (Test-Path (Join-Path $Root ".env"))) {
    & $Py "scripts\configure_firebase.py" --mode fixture
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $env:AEGIS_OPERATOR_SECRET = 'op-DldLjUKKH8eOutJfQ3QbNzwhO0q-Nqw_'
}

$env:WEB_CONCURRENCY = "1"
$env:PYTHONUNBUFFERED = "1"
$env:PYTHONPATH = "$Root;$Root\backend"

foreach ($port in @(8000, 5173)) {
    $busy = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($busy) {
        $pids = ($busy | Select-Object -ExpandProperty OwningProcess -Unique) -join ", "
        throw "Port $port is already in use (PID $pids). Stop the existing process before running start.ps1."
    }
}

Write-Host "Starting AegisTwin FastAPI backend (with local Document Service) on http://127.0.0.1:8000 ..."
$backendProc = Start-Process -FilePath $Py `
    -ArgumentList "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000", "--workers", "1" `
    -WorkingDirectory $Root -NoNewWindow -PassThru

Write-Host "Waiting for backend initialization and Firebase Spark discovery..."
$ready = $false
for ($i = 0; $i -lt 90; $i++) {
    if ($backendProc.HasExited) {
        throw "Backend process exited unexpectedly with code $($backendProc.ExitCode)."
    }
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:8000/api/health" -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 1
    }
}
if (-not $ready) {
    Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
    throw "Backend did not become ready at http://127.0.0.1:8000/api/health within 90s."
}

Write-Host "Starting AegisTwin React Obsidian frontend on http://localhost:5173 ..."
$frontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "--prefix", "frontend", "run", "dev", "--", "--port", "5173" `
    -WorkingDirectory $Root -NoNewWindow -PassThru

Write-Host ""
Write-Host "AegisTwin Dashboard : http://localhost:5173"
Write-Host "FastAPI Backend API : http://127.0.0.1:8000/api/health"
Write-Host "Local Document Svc  : http://127.0.0.1:8000/document-service/healthz"
Write-Host "Press Ctrl+C to stop both processes."

try {
    Wait-Process -Id $backendProc.Id, $frontendProc.Id
} finally {
    if ($backendProc -and -not $backendProc.HasExited) { Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue }
    if ($frontendProc -and -not $frontendProc.HasExited) { Stop-Process -Id $frontendProc.Id -Force -ErrorAction SilentlyContinue }
}
