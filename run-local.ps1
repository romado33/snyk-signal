# ─────────────────────────────────────────────────────────────────────────────
# run-local.ps1 — Start Snyk Signal locally (without Docker)
# Usage: .\run-local.ps1
# ─────────────────────────────────────────────────────────────────────────────
param(
    [string]$ScansDir = "$PSScriptRoot\samples\snyk-outputs",
    [string]$OutDir   = "$PSScriptRoot\out",
    [string]$ConfigDir = "$PSScriptRoot\config"
)

$env:SCANS_DIR  = $ScansDir
$env:OUT_DIR    = $OutDir
$env:CONFIG_DIR = $ConfigDir

Write-Host ""
Write-Host "╔══════════════════════════════════════════╗"
Write-Host "║       Snyk Signal — Local Mode           ║"
Write-Host "╚══════════════════════════════════════════╝"
Write-Host "  Scans:   $ScansDir"
Write-Host "  Output:  $OutDir"
Write-Host "  Config:  $ConfigDir"
Write-Host ""
Write-Host "  Dashboard → http://localhost:8000"
Write-Host "  API docs  → http://localhost:8000/docs"
Write-Host ""
Write-Host "  Tip: Drop Snyk JSON/SARIF files into samples\snyk-outputs\ then"
Write-Host "       click Refresh in the dashboard."
Write-Host ""

# Create venv if it doesn't exist
if (-not (Test-Path ".venv")) {
    Write-Host "Creating virtual environment…"
    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt -q
    pip install pyyaml -q
} else {
    .\.venv\Scripts\Activate.ps1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
