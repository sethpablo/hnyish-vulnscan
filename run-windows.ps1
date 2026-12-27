$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host ""
Write-Host " HNYISH VULNSCAN - Windows launcher" -ForegroundColor Cyan
Write-Host ""

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker CLI not found. Install Docker Desktop, open it, wait for Engine running, then reopen PowerShell."
}

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Engine is not running. Open Docker Desktop and wait until it says Engine running."
}

docker compose version
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose plugin is unavailable. Update Docker Desktop."
}

if (-not (Test-Path ".env")) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $secret = ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
    @(
        "ZAP_API_KEY=$secret"
        "SCAN_TIMEOUT_SECONDS=600"
    ) | Set-Content -Path ".env" -Encoding ASCII
    Write-Host "Created local .env configuration."
}

Write-Host "Building and starting HNYISH VULNSCAN..." -ForegroundColor Cyan
docker compose up -d --build
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose failed. Run: docker compose logs --tail=100"
}

Write-Host "Waiting for the web dashboard..."
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $response = Invoke-WebRequest -Uri "http://localhost:8501/_stcore/health" -TimeoutSec 3 -UseBasicParsing
        if ($response.StatusCode -eq 200) { $ready = $true; break }
    } catch {
        Start-Sleep -Seconds 2
    }
}

docker compose ps
if ($ready) {
    Write-Host "HNYISH VULNSCAN is ready: http://localhost:8501" -ForegroundColor Green
    Start-Process "http://localhost:8501"
} else {
    Write-Warning "The app did not respond yet. Inspect logs with: docker compose logs --tail=100"
}
