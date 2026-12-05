# One command to get the demo ready:   powershell -ExecutionPolicy Bypass -File .\demo.ps1
# Starts the stack, waits until it is healthy, and prints where to look.

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if (-not (Test-Path ".env")) {
    Write-Host "No .env found. Copy .env.example to .env and fill in the passwords and DASH_TOKEN first." -ForegroundColor Yellow
    exit 1
}

docker compose up -d --build
if ($LASTEXITCODE -ne 0) { Write-Host "docker compose failed" -ForegroundColor Red; exit 1 }

Write-Host "Waiting for the portal..." -NoNewline
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:8080/" -UseBasicParsing -TimeoutSec 3
        if ($r.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
    Write-Host "." -NoNewline
    Start-Sleep -Seconds 2
}
Write-Host ""
if (-not $ready) { Write-Host "The portal did not come up. Run: docker compose logs backend nginx" -ForegroundColor Red; exit 1 }

Write-Host "Tip: Overview > Guided demo > Clear demo data gives a clean screen before you present."
Write-Host ""
Write-Host "Attacker portal : http://127.0.0.1:8080" -ForegroundColor Green
Write-Host "Defender console: http://127.0.0.1:8081  (sign in with DASH_TOKEN from .env)" -ForegroundColor Green
Write-Host "Script to follow: docs/DEMO_SCRIPT.md"
