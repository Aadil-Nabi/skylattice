# Resets the console to a clean "before" state for a repeatable take:
#   - classical crypto mode (verdict: Not PQC-ready)
#   - empty demo data (customers / payments / audit cleared)
#
# Run from the project root while the stack is up:
#   .\demo-reset.ps1
#
# Uses the bundled curl.exe (-k skips the private-CA warning); works in both
# Windows PowerShell 5.1 and PowerShell 7. Goes through the web proxy, so no
# client certificate is needed.

$base = "https://localhost:3000/api"

Write-Host "Setting classical mode..." -ForegroundColor Cyan
curl.exe -sk -X POST "$base/v1/assessment/mode?pqc=false"
Write-Host ""

Write-Host "Clearing demo data..." -ForegroundColor Cyan
curl.exe -sk -X POST "$base/v1/assessment/reset"
Write-Host ""

Write-Host "Done. Refresh https://localhost:3000 - verdict should read 'Not PQC-ready', 0 customers." -ForegroundColor Green
