#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$NewBinaryPath,

    [string]$InstallDir = (Join-Path $env:ProgramFiles "NetPulse"),
    [string]$DataDir = (Join-Path $env:ProgramData "NetPulse"),
    [string]$ServiceName = "NetPulse",
    [string]$ReadyUrl = "http://127.0.0.1:8080/readyz",
    [int]$ReadyTimeoutSeconds = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $NewBinaryPath)) {
    throw "New binary not found at $NewBinaryPath"
}

$targetExe = Join-Path $InstallDir "netpulse.exe"
$configPath = Join-Path $DataDir "netpulse.yaml"
$dbPath = Join-Path $DataDir "netpulse.db"

if (-not (Test-Path -LiteralPath $targetExe)) {
    throw "Existing binary not found at $targetExe; run install.ps1 instead."
}

# Validate existing configuration against the new binary before stopping service.
& $NewBinaryPath validate-config -config $configPath -service
if ($LASTEXITCODE -ne 0) {
    throw "New binary rejected existing configuration at $configPath"
}

$timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$backupDir = Join-Path $DataDir ("backup-" + $timestamp)
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null

# 1. Stop service cleanly.
$svc = Get-Service -Name $ServiceName -ErrorAction Stop
if ($svc.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
}

# 2. Backup binary, config, and SQLite database files.
$prevExeBackup = Join-Path $backupDir "netpulse.exe"
Copy-Item -LiteralPath $targetExe -Destination $prevExeBackup -Force
if (Test-Path -LiteralPath $configPath) {
    Copy-Item -LiteralPath $configPath -Destination (Join-Path $backupDir "netpulse.yaml") -Force
}
foreach ($suffix in @("", "-wal", "-shm")) {
    $src = $dbPath + $suffix
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $backupDir ("netpulse.db" + $suffix)) -Force
    }
}

# 3. Replace binary and start service.
Copy-Item -LiteralPath $NewBinaryPath -Destination $targetExe -Force
Start-Service -Name $ServiceName

# 4. Readiness check; rollback binary only (never downgrade DB schema) on failure.
$deadline = (Get-Date).AddSeconds($ReadyTimeoutSeconds)
$ready = $false
while ((Get-Date) -lt $deadline) {
    try {
        $resp = Invoke-WebRequest -Uri $ReadyUrl -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {
        Start-Sleep -Milliseconds 500
    }
}

if (-not $ready) {
    Write-Warning "Readiness check failed after upgrade; rolling back binary without downgrading schema."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $prevExeBackup -Destination $targetExe -Force
    Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    throw "Upgrade failed readiness check at $ReadyUrl; previous binary restored."
}

Write-Output "Upgrade completed and verified at $ReadyUrl (backup saved in $backupDir)"
