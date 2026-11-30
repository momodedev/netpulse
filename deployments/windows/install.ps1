#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [string]$ConfigSource = "",
    [string]$InstallDir = (Join-Path $env:ProgramFiles "NetPulse"),
    [string]$DataDir = (Join-Path $env:ProgramData "NetPulse"),
    [string]$ServiceName = "NetPulse",
    [string]$ReadyUrl = "http://127.0.0.1:8080/readyz",
    [int]$ReadyTimeoutSeconds = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Binary not found at $BinaryPath"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "logs") | Out-Null

$targetExe = Join-Path $InstallDir "netpulse.exe"
$targetConfig = Join-Path $DataDir "netpulse.yaml"

# Stop existing service if already installed (idempotent install).
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing -and $existing.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force
    $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
}

Copy-Item -LiteralPath $BinaryPath -Destination $targetExe -Force

if ($ConfigSource -ne "" -and -not (Test-Path -LiteralPath $targetConfig)) {
    Copy-Item -LiteralPath $ConfigSource -Destination $targetConfig -Force
}

if (-not (Test-Path -LiteralPath $targetConfig)) {
    throw "Configuration file missing at $targetConfig. Provide -ConfigSource."
}

# Validate configuration before registering or starting the service.
& $targetExe validate-config -config $targetConfig -service
if ($LASTEXITCODE -ne 0) {
    throw "Configuration validation failed for $targetConfig"
}

if (-not $existing) {
    & $targetExe service install -config $targetConfig
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install Windows service $ServiceName"
    }
    # Configure virtual service account (NT SERVICE\NetPulse) where supported.
    & sc.exe config $ServiceName obj= "NT SERVICE\$ServiceName" | Out-Null
}

# Apply least-privilege ACLs on DataDir (SYSTEM, Administrators, NT SERVICE\NetPulse).
& icacls.exe $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "NT SERVICE\${ServiceName}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply restrictive ACLs to $DataDir"
}

Start-Service -Name $ServiceName

# Verify /readyz endpoint before reporting success.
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
    throw "NetPulse service started but readiness check failed at $ReadyUrl"
}

Write-Output "NetPulse installed and ready at $ReadyUrl"
