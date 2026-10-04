<#
.SYNOPSIS
Installs and starts the AepttasShield Endpoint Agent as a Windows Service.

.DESCRIPTION
This script must be run as Administrator. It registers the compiled agent.exe
with the Windows Service Control Manager (SCM), sets it to start automatically,
and initiates the service.

It automatically finds agent.exe — either from the pre-built bin/ folder
(for cloners who skipped compilation) or from target/release/ (self-compiled).
#>

$ServiceName = "AepttasShield"
$DisplayName = "AepttasShield Endpoint Agent"
$Description = "Enterprise Data Loss Prevention Agent — file, USB, clipboard, print & screenshot monitoring."

# --- Auto-detect agent.exe location ---
$RootPath   = Split-Path $PSScriptRoot -Parent
$BinPath    = Join-Path $RootPath "bin\agent.exe"          # Pre-built (for cloners)
$ReleasePath = Join-Path $PSScriptRoot "target\release\agent.exe"  # Self-compiled

if (Test-Path $ReleasePath) {
    $AgentExe = $ReleasePath
    Write-Host "Using self-compiled agent: $AgentExe" -ForegroundColor Cyan
} elseif (Test-Path $BinPath) {
    $AgentExe = $BinPath
    Write-Host "Using pre-built agent from bin/: $AgentExe" -ForegroundColor Cyan
} else {
    Write-Host "ERROR: Cannot find agent.exe!" -ForegroundColor Red
    Write-Host "Options:" -ForegroundColor Yellow
    Write-Host "  1. Use pre-built binary: agent.exe should be in bin\" -ForegroundColor Yellow
    Write-Host "  2. Compile yourself:  cd agent && cargo build --release" -ForegroundColor Yellow
    exit 1
}

Write-Host "Installing $ServiceName as a Windows Service..." -ForegroundColor Cyan

# Stop and remove existing service if present
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Write-Host "Existing service found. Stopping and removing..." -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName
    Start-Sleep -Seconds 2
}

# Register as Windows Service (auto-start on boot)
Write-Host "Registering service with Windows SCM..."
New-Service -Name $ServiceName `
            -BinaryPathName $AgentExe `
            -DisplayName $DisplayName `
            -Description $Description `
            -StartupType Automatic

# Start immediately
Write-Host "Starting service..."
Start-Service -Name $ServiceName

Write-Host ""
Write-Host "SUCCESS: $DisplayName is now running as a background Windows Service!" -ForegroundColor Green
Write-Host "  - It will start automatically on every Windows boot." -ForegroundColor Green
Write-Host "  - Check status: services.msc -> look for '$ServiceName'" -ForegroundColor Green
Write-Host "  - Stop it:      Stop-Service -Name $ServiceName" -ForegroundColor Green
Write-Host "  - Uninstall:    Stop-Service $ServiceName; sc.exe delete $ServiceName" -ForegroundColor Green
