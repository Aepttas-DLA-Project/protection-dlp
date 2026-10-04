$ErrorActionPreference = "Stop"

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "AepttasShield Enterprise DLP - Integration Test Suite" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

cd $PSScriptRoot\backend
.\.venv\Scripts\Activate.ps1

$tests = @(
    "test_edm.py",
    "test_genai.py",
    "test_casb.py",
    "test_email.py",
    "test_ueba.py",
    "test_discovery.py",
    "test_ocr.py"
)

foreach ($test in $tests) {
    if (Test-Path $test) {
        Write-Host "---------------------------------------------" -ForegroundColor Yellow
        Write-Host "Running $test..." -ForegroundColor Yellow
        Write-Host "---------------------------------------------" -ForegroundColor Yellow
        python $test
        Write-Host ""
    } else {
        Write-Host "Skipping $test (Not found)" -ForegroundColor DarkGray
    }
}

Write-Host "=============================================" -ForegroundColor Green
Write-Host "All tests completed!" -ForegroundColor Green
Write-Host "=============================================" -ForegroundColor Green
