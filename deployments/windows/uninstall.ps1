#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles "NetPulse"),
    [string]$DataDir = (Join-Path $env:ProgramData "NetPulse"),
    [string]$ServiceName = "NetPulse",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$targetExe = Join-Path $InstallDir "netpulse.exe"
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(15))
    }
    if (Test-Path -LiteralPath $targetExe) {
        & $targetExe service uninstall
    } else {
        & sc.exe delete $ServiceName | Out-Null
    }
}

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
}

Write-Output "NetPulse uninstalled successfully."
