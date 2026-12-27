# One-click local startup script for IronGate Agent (Windows PowerShell)
param(
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $RepoRoot "backend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"

Set-Location $BackendDir

if (-not (Test-Path $VenvPython)) {
    Write-Host "[IronGate] Creating Python 3.11 virtual environment..." -ForegroundColor Cyan
    if (Get-Command py -ErrorAction SilentlyContinue) {
        py -3.11 -m venv .venv
    } else {
        python -m venv .venv
    }
    Write-Host "[IronGate] Installing dependencies..." -ForegroundColor Cyan
    & $VenvPython -m pip install --upgrade pip
    & $VenvPython -m pip install -r requirements.txt
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host " IronGate Agent v1.0.0 starting on http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host " Web Control Plane : http://127.0.0.1:$Port/" -ForegroundColor Cyan
Write-Host " Swagger API Docs  : http://127.0.0.1:$Port/docs" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""

& $VenvPython -m uvicorn app.main:app --reload --host 127.0.0.1 --port $Port
