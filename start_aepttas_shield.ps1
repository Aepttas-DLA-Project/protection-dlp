<#
.SYNOPSIS
Master Launcher for AepttasShield Enterprise DLP

.DESCRIPTION
This script starts the Python FastAPI Backend, the Rust Endpoint Agent, 
and the React Frontend Control Center simultaneously, connecting them as one unified application.
#>

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "   Starting AepttasShield Enterprise DLP  " -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

$RootDir = $PSScriptRoot
$BackendDir = Join-Path $RootDir "backend"
$AgentDir = Join-Path $RootDir "agent"
$FrontendDir = Join-Path $RootDir "frontend"

# 1. Start the FastAPI Backend
Write-Host "[1/3] Starting Python FastAPI Backend..." -ForegroundColor Yellow
$BackendCmd = "cd '$BackendDir'; if (!(Test-Path .venv)) { python -m venv .venv }; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt -q; uvicorn app.main:app --reload --port 8000"

Start-Process powershell.exe -ArgumentList "-NoExit -Command `"$BackendCmd`"" -WindowStyle Minimized

Write-Host "Waiting for backend to initialize..." -ForegroundColor DarkGray
$maxRetries = 15
$retryCount = 0
$backendReady = $false

while (-not $backendReady -and $retryCount -lt $maxRetries) {
    try {
        $response = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -Method Get -ErrorAction Stop
        if ($response.status -eq "healthy") {
            $backendReady = $true
            Write-Host "Backend is healthy!" -ForegroundColor Green
        }
    } catch {
        Start-Sleep -Seconds 1
        $retryCount++
        Write-Host "." -NoNewline -ForegroundColor DarkGray
    }
}
Write-Host ""

if (-not $backendReady) {
    Write-Host "Backend failed to start. Exiting." -ForegroundColor Red
    exit 1
}

# 2. Start the Frontend Web Control Center
Write-Host "[2/3] Starting React Web UI Dashboard..." -ForegroundColor Yellow
$FrontendCmd = "cd '$FrontendDir'; npm run dev"
Start-Process powershell.exe -ArgumentList "-NoExit -Command `"$FrontendCmd`"" -WindowStyle Minimized

# 3. Start the Rust Agent
Write-Host "[3/3] Starting Rust Endpoint Agent..." -ForegroundColor Yellow
$AgentCmd = "cd '$AgentDir'; cargo run"

Start-Process powershell.exe -ArgumentList "-NoExit -Command `"$AgentCmd`"" -WindowStyle Normal

Write-Host ""
Write-Host "==========================================" -ForegroundColor Green
Write-Host "   System is now LIVE and MONITORING!     " -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Green
Write-Host "Frontend Web Dashboard: http://localhost:5173" -ForegroundColor Cyan
Write-Host "Backend API Docs:       http://127.0.0.1:8000/docs" -ForegroundColor Cyan
Write-Host "Backend Health Check:   http://127.0.0.1:8000/health" -ForegroundColor Cyan
Write-Host ""
Write-Host "Try creating a file, copying sensitive text, or testing the interactive UI tools!"
Write-Host "To shut down, close the terminal windows."
