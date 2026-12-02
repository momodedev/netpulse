[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "NetPulse\observability")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$pidsFile = Join-Path $InstallRoot "pids.json"
if (-not (Test-Path -LiteralPath $pidsFile)) {
    Write-Output "No running observability PIDs recorded at $pidsFile"
    return
}

$pids = Get-Content -Path $pidsFile -Raw | ConvertFrom-Json
foreach ($prop in $pids.PSObject.Properties) {
    $id = [int]$prop.Value
    $proc = Get-Process -Id $id -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
        Write-Output "Stopped $($prop.Name) (PID $id)"
    } else {
        Write-Output "$($prop.Name) (PID $id) already stopped"
    }
}

Remove-Item -LiteralPath $pidsFile -Force -ErrorAction SilentlyContinue
