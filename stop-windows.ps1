$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
docker compose down
if ($LASTEXITCODE -ne 0) { throw "Could not stop the Docker Compose services." }
Write-Host "HNYISH VULNSCAN stopped." -ForegroundColor Green
