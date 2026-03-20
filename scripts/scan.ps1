# ─────────────────────────────────────────────────────────────────────────────
# scan.ps1 — Runs all Snyk scan types against target-app, saves outputs,
#            then starts the dashboard automatically.
# Usage: .\scripts\scan.ps1
# ─────────────────────────────────────────────────────────────────────────────
param(
    [string]$Target    = "$PSScriptRoot\..\target-app",
    [string]$Project   = "snyk-signal-demo",
    [string]$OutDir    = "$PSScriptRoot\..\samples\snyk-outputs"
)

$ErrorActionPreference = "Continue"

Write-Host ""
Write-Host "╔══════════════════════════════════════════╗"
Write-Host "║       Snyk Signal — Scan Runner          ║"
Write-Host "╚══════════════════════════════════════════╝"
Write-Host "  Target:  $Target"
Write-Host "  Project: $Project"
Write-Host "  Output:  $OutDir"
Write-Host ""

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# ── Check token ─────────────────────────────────────────────────────────────
$envFile = "$PSScriptRoot\..\\.env"
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        if ($_ -match "^SNYK_TOKEN=(.+)$") {
            $env:SNYK_TOKEN = $Matches[1]
        }
    }
}

if (-not $env:SNYK_TOKEN) {
    Write-Host "❌ SNYK_TOKEN not found." -ForegroundColor Red
    Write-Host ""
    Write-Host "  1. Go to: https://app.snyk.io/account"
    Write-Host "  2. Copy your Auth Token"
    Write-Host "  3. Either:"
    Write-Host "     a) Run: `$env:SNYK_TOKEN = 'your-token-here'"
    Write-Host "        then re-run this script"
    Write-Host "     b) Or paste your token into .env as: SNYK_TOKEN=your-token-here"
    Write-Host ""
    exit 1
}

# ── Auth ─────────────────────────────────────────────────────────────────────
Write-Host "▶ Authenticating with Snyk..." -ForegroundColor Cyan
snyk auth $env:SNYK_TOKEN --quiet 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Authentication failed. Check your token." -ForegroundColor Red
    exit 1
}
Write-Host "  ✅ Authenticated" -ForegroundColor Green
Write-Host ""

# ── 1. Open Source scan ──────────────────────────────────────────────────────
Write-Host "▶ Snyk Open Source scan (dependencies)..." -ForegroundColor Cyan
$ossOut = "$OutDir\snyk-oss.json"
snyk test $Target --json --project-name=$Project 2>$null | Out-File -FilePath $ossOut -Encoding utf8
Write-Host "  ✅ Saved: $ossOut" -ForegroundColor Green
Write-Host ""

# ── 2. Code (SAST) scan ──────────────────────────────────────────────────────
Write-Host "▶ Snyk Code scan (SAST)..." -ForegroundColor Cyan
$codeOut = "$OutDir\snyk-code.json"
snyk code test $Target --sarif 2>$null | Out-File -FilePath $codeOut -Encoding utf8
Write-Host "  ✅ Saved: $codeOut" -ForegroundColor Green
Write-Host ""

# ── 3. IaC scan (if applicable) ──────────────────────────────────────────────
$iacFiles = Get-ChildItem -Path $Target -Include "*.yml","*.yaml","*.tf" -Recurse -ErrorAction SilentlyContinue
if ($iacFiles) {
    Write-Host "▶ Snyk IaC scan..." -ForegroundColor Cyan
    $iacOut = "$OutDir\snyk-iac.json"
    snyk iac test $Target --json 2>$null | Out-File -FilePath $iacOut -Encoding utf8
    Write-Host "  ✅ Saved: $iacOut" -ForegroundColor Green
    Write-Host ""
} else {
    Write-Host "  ⏭  No IaC files found — skipping IaC scan." -ForegroundColor Gray
    Write-Host ""
}

# ── Summary ──────────────────────────────────────────────────────────────────
Write-Host "✅ All scans complete." -ForegroundColor Green
Write-Host ""
Write-Host "  Files written to: $OutDir"
Write-Host ""

# ── Start dashboard ──────────────────────────────────────────────────────────
Write-Host "▶ Starting dashboard..." -ForegroundColor Cyan
Write-Host "  Opening http://localhost:8000"
Write-Host "  Press Ctrl+C to stop."
Write-Host ""

$scriptRoot = "$PSScriptRoot\.."
Set-Location $scriptRoot

if (-not (Test-Path ".venv")) {
    Write-Host "  Creating virtual environment..." -ForegroundColor Yellow
    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt -q
    pip install pyyaml -q
} else {
    .\.venv\Scripts\Activate.ps1
}

$env:SCANS_DIR  = (Resolve-Path $OutDir).Path
$env:OUT_DIR    = (Resolve-Path ".\out").Path
$env:CONFIG_DIR = (Resolve-Path ".\config").Path

# Open browser after a short delay
Start-Job -ScriptBlock {
    Start-Sleep 3
    Start-Process "http://localhost:8000"
} | Out-Null

uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
