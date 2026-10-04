Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "   AepttasShield DLP Automated Tester" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "NOTE: Make sure your Python backend and Rust agent are running first!" -ForegroundColor Yellow
Write-Host ""

# 1. Test Clipboard Monitoring
Write-Host "[1/3] Testing Clipboard Monitoring..." -ForegroundColor Green
$testText = "CONFIDENTIAL: Project AepttasShield Q4 Earnings Report (Automated Test)"
Set-Clipboard -Value $testText
Write-Host "      -> Placed confidential text into Windows Clipboard."
Start-Sleep -Seconds 2

# 2. Test File Monitoring
Write-Host "`n[2/3] Testing File Monitoring..." -ForegroundColor Green
$testFile = "$env:USERPROFILE\dlp_automated_test_file.txt"
Write-Host "      -> Creating file: $testFile"
New-Item -Path $testFile -ItemType File -Force | Out-Null
Start-Sleep -Seconds 1

Write-Host "      -> Modifying file..."
Set-Content -Path $testFile -Value "This is secret data."
Start-Sleep -Seconds 1

Write-Host "      -> Deleting file..."
Remove-Item -Path $testFile -Force
Start-Sleep -Seconds 2

# 3. Test USB Monitoring
Write-Host "`n[3/3] Testing USB Monitoring..." -ForegroundColor Green
Write-Host "      -> USB connection events must be tested manually because they rely on physical hardware." -ForegroundColor Yellow
Write-Host "      -> Please plug in a USB flash drive or your phone now to test it!" -ForegroundColor Yellow
Write-Host ""
Write-Host "Automated tests complete! Check your Python backend terminal to see the events." -ForegroundColor Cyan
