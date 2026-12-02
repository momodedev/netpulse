[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "NetPulse\observability"),
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [string]$NetPulseConfig = "",
    [switch]$SkipNetPulse
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$promDir = Join-Path $InstallRoot "prometheus"
$grafDir = Join-Path $InstallRoot "grafana"
$promExe = Join-Path $promDir "prometheus.exe"
$promTool = Join-Path $promDir "promtool.exe"
$grafExe = Join-Path $grafDir "bin\grafana.exe"
$grafUseServerSubcmd = $true
if (-not (Test-Path -LiteralPath $grafExe)) {
    $grafExe = Join-Path $grafDir "bin\grafana-server.exe"
    $grafUseServerSubcmd = $false
}

if (-not (Test-Path -LiteralPath $promExe)) {
    throw "Prometheus not found at $promExe"
}
if (-not (Test-Path -LiteralPath $grafExe)) {
    throw "Grafana not found under $(Join-Path $grafDir 'bin')"
}

$promConfigSrc = Join-Path $RepoRoot "deployments\prometheus\prometheus.yml"
$promConfigDst = Join-Path $promDir "netpulse-prometheus.yml"
$promDataDir   = Join-Path $promDir "data"
$logsDir       = Join-Path $InstallRoot "logs"
$pidsFile      = Join-Path $InstallRoot "pids.json"

New-Item -ItemType Directory -Force -Path $promDataDir, $logsDir | Out-Null
Copy-Item -LiteralPath $promConfigSrc -Destination $promConfigDst -Force

# Validate Prometheus configuration with promtool before starting.
if (Test-Path -LiteralPath $promTool) {
    & $promTool check config $promConfigDst
    if ($LASTEXITCODE -ne 0) {
        throw "promtool config validation failed for $promConfigDst"
    }
}

# Ensure Infinity plugin is installed for live NetPulse API diagnosis & timeline panels.
$grafPluginsDir = Join-Path $grafDir "data\plugins"
if (-not (Test-Path -LiteralPath (Join-Path $grafPluginsDir "yesoreyeram-infinity-datasource"))) {
    New-Item -ItemType Directory -Force -Path $grafPluginsDir | Out-Null
    Push-Location $grafDir
    try {
        if ($grafUseServerSubcmd) {
            & $grafExe cli --pluginsDir "$grafPluginsDir" plugins install yesoreyeram-infinity-datasource
        } else {
            & (Join-Path $grafDir "bin\grafana-cli.exe") --pluginsDir "$grafPluginsDir" plugins install yesoreyeram-infinity-datasource
        }
    } finally {
        Pop-Location
    }
}

# Provision Grafana datasources, dashboard provider, dashboard JSON, and loopback custom.ini.
$grafConfDir   = Join-Path $grafDir "conf"
$grafProvDs    = Join-Path $grafConfDir "provisioning\datasources"
$grafProvDash  = Join-Path $grafConfDir "provisioning\dashboards"
$grafDashFiles = Join-Path $grafProvDash "files"
$grafDataDir   = Join-Path $grafDir "data"

New-Item -ItemType Directory -Force -Path $grafProvDs, $grafProvDash, $grafDashFiles, $grafDataDir | Out-Null

Get-ChildItem -Path (Join-Path $RepoRoot "deployments\grafana\provisioning\datasources") -Filter "*.yml" | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $grafProvDs $_.Name) -Force
}

Copy-Item -LiteralPath (Join-Path $RepoRoot "deployments\grafana\dashboards\netpulse.json") `
    -Destination (Join-Path $grafDashFiles "netpulse.json") -Force

$dashFilesSlash = $grafDashFiles.Replace('\', '/')
$dashProviderYaml = @"
apiVersion: 1

providers:
  - name: NetPulse
    orgId: 1
    folder: NetPulse
    type: file
    disableDeletion: false
    editable: false
    updateIntervalSeconds: 30
    options:
      path: $dashFilesSlash
      foldersFromFilesStructure: false
"@
[System.IO.File]::WriteAllText((Join-Path $grafProvDash "netpulse.yml"), $dashProviderYaml, [System.Text.UTF8Encoding]::new($false))

$customIni = @"
[server]
protocol = http
http_addr = 127.0.0.1
http_port = 3000

[security]
admin_user = admin
admin_password = admin

[auth.anonymous]
enabled = true
org_name = Main Org.
org_role = Viewer

[dashboards]
default_home_dashboard_path = $dashFilesSlash/netpulse.json

[analytics]
reporting_enabled = false
check_for_updates = false
"@
[System.IO.File]::WriteAllText((Join-Path $grafConfDir "custom.ini"), $customIni, [System.Text.UTF8Encoding]::new($false))

function Test-LocalPort {
    param([int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(300, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

$pids = @{}
if (Test-Path -LiteralPath $pidsFile) {
    try {
        $existingPids = Get-Content -Path $pidsFile -Raw | ConvertFrom-Json
        foreach ($prop in $existingPids.PSObject.Properties) {
            if (Get-Process -Id ([int]$prop.Value) -ErrorAction SilentlyContinue) {
                $pids[$prop.Name] = [int]$prop.Value
            }
        }
    } catch {}
}

# 1. Start NetPulse if requested and not already listening on 8080.
if (-not $SkipNetPulse) {
    if (-not (Test-LocalPort -Port 8080)) {
        $npExe = Join-Path $RepoRoot "bin\netpulse.exe"
        if ($NetPulseConfig -eq "") {
            $NetPulseConfig = Join-Path $RepoRoot "local\netpulse.yaml"
        }
        if (-not (Test-Path -LiteralPath $npExe)) {
            throw "NetPulse binary not found at $npExe. Build it first."
        }
        if (-not (Test-Path -LiteralPath $NetPulseConfig)) {
            throw "NetPulse config not found at $NetPulseConfig."
        }
        $npProc = Start-Process -FilePath $npExe `
            -ArgumentList "run -config `"$NetPulseConfig`"" `
            -WorkingDirectory $RepoRoot `
            -RedirectStandardOutput (Join-Path $logsDir "netpulse.stdout.log") `
            -RedirectStandardError (Join-Path $logsDir "netpulse.stderr.log") `
            -WindowStyle Hidden -PassThru
        $pids["netpulse"] = $npProc.Id
    }
}

# 2. Start Prometheus if not already listening on 9090.
if (-not (Test-LocalPort -Port 9090)) {
    $promArgStr = "--config.file=`"$promConfigDst`" --storage.tsdb.path=`"$promDataDir`" --web.listen-address=127.0.0.1:9090 --storage.tsdb.retention.time=15d"
    $promProc = Start-Process -FilePath $promExe `
        -ArgumentList $promArgStr `
        -WorkingDirectory $promDir `
        -RedirectStandardOutput (Join-Path $logsDir "prometheus.stdout.log") `
        -RedirectStandardError (Join-Path $logsDir "prometheus.stderr.log") `
        -WindowStyle Hidden -PassThru
    $pids["prometheus"] = $promProc.Id
}

# 3. Start Grafana if not already listening on 3000.
if (-not (Test-LocalPort -Port 3000)) {
    $grafCfgPath = Join-Path $grafConfDir "custom.ini"
    $grafArgStr = "-homepath `"$grafDir`" -config `"$grafCfgPath`""
    if ($grafUseServerSubcmd) {
        $grafArgStr = "server $grafArgStr"
    }
    $grafProc = Start-Process -FilePath $grafExe `
        -ArgumentList $grafArgStr `
        -WorkingDirectory $grafDir `
        -RedirectStandardOutput (Join-Path $logsDir "grafana.stdout.log") `
        -RedirectStandardError (Join-Path $logsDir "grafana.stderr.log") `
        -WindowStyle Hidden -PassThru
    $pids["grafana"] = $grafProc.Id
}

if ($pids.Count -gt 0) {
    $pids | ConvertTo-Json | Set-Content -Path $pidsFile -Encoding UTF8
}

# Wait for readiness across all components.
$endpoints = @(
    @{ Name = "NetPulse";   Url = "http://127.0.0.1:8080/readyz"; Skip = [bool]$SkipNetPulse },
    @{ Name = "Prometheus"; Url = "http://127.0.0.1:9090/-/ready"; Skip = $false },
    @{ Name = "Grafana";    Url = "http://127.0.0.1:3000/api/health"; Skip = $false }
)

foreach ($ep in $endpoints) {
    if ($ep.Skip) { continue }
    $ok = $false
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri $ep.Url -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $ok = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $ok) {
        throw "$($ep.Name) did not become ready at $($ep.Url). Check logs in $logsDir"
    }
    Write-Output "$($ep.Name) ready at $($ep.Url)"
}

Write-Output "Dashboard URL: http://127.0.0.1:3000/d/netpulse-win-overview/netpulse-for-windows-11-enterprise"
