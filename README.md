# NetPulse for Windows 11 Enterprise (`netpulse-win`)

NetPulse is a low-impact local Windows service written in Go that continuously measures network quality (TCP and optional Windows `IcmpSendEcho2` RTT/jitter/loss, DNS latency, Windows IP Helper `GetIfEntry2` adapter & VPN state, Native Wi-Fi `WlanQueryInterface` signal quality, and optional controlled HTTPS throughput), stores bounded history in SQLite (WAL mode), exposes Prometheus metrics and a loopback Chi HTTP API, and produces deterministic and optional LLM-assisted diagnoses.

## Architecture

- **Configuration (`internal/config`):** Strict YAML loader (`KnownFields(true)`), startup validation (loopback-only enforcement, HTTPS-only remote endpoints, retention >= largest analysis window, `NETPULSE_`-prefixed secret env vars only), redacted config logging, and SHA-256 config digest.
- **Domain & Math (`internal/domain`):** Typed enums/constants, UTC timestamps, nanosecond internal durations, exact RTT percentiles, gap-reset jitter calculation, loss ratios, linear Windows Wi-Fi RSSI estimation, and HMAC-SHA256 privacy hashing.
- **Storage (`internal/store` & `migrations/`):** Pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`) in WAL mode with embedded SQL migrations (`//go:embed`), single-writer batched inserts, passive/truncate checkpoints, 1m/15m rollups, and bounded-chunk retention.
- **Probes (`internal/probe` & `internal/probe/windows`):** Single-flight jittered scheduler, TCP RTT probe (separating DNS lookup from connect latency), optional Windows ICMP (`iphlpapi.dll` `IcmpSendEcho2`), round-robin DNS probe, Windows adapter (`GetIfEntry2`) + Native Wi-Fi (`wlanapi.dll` `WlanQueryInterface`) + VPN heuristic collector, and bounded HTTPS throughput probe with semaphore(1) and redirect validation.
- **Metrics & Aggregator (`internal/metrics` & `internal/aggregator`):** Dedicated Prometheus registry exporting all `netpulse_*` metrics with bounded low-cardinality labels, plus a single normalization bus with drop-oldest sample backpressure and high-priority event preservation.
- **Analyzer (`internal/analyzer`):** Immutable window snapshot builder, deterministic rule engine (`healthy|degraded|unstable|unknown`, cause precedence, coverage/agreement confidence formula, exact findings, approved suggestion catalog), and optional HTTPS LLM summarizer supporting **Microsoft Entra ID** (`DefaultAzureCredential`, scope `https://ai.azure.com/.default`) or API key auth, OpenAI v1 **Responses API** (`/openai/v1/responses`) and **Chat Completions API**, strict JSON schema validation, 60s cache, concurrency=1 (`429`), and automatic `rules_fallback`.
- **HTTP API (`internal/api`):** Chi v5 loopback server (`RequestID -> Access Log -> Recoverer -> 1 MiB Body Limit -> Timeout`) with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and bearer-token auth on `POST /api/v1/throughput`.
- **Service & CLI (`internal/service` & `cmd/netpulse`):** Interactive console mode and Windows SCM service mode (`golang.org/x/sys/windows/svc`), rotating JSON logs with automatic secret redaction, and PowerShell install/uninstall/upgrade scripts.

## CLI Commands

```powershell
netpulse.exe run -config .\configs\netpulse.example.yaml
netpulse.exe validate-config -config .\configs\netpulse.example.yaml -service
netpulse.exe service install -config C:\ProgramData\NetPulse\netpulse.yaml
netpulse.exe service uninstall
netpulse.exe version
```

## HTTP Endpoints (`127.0.0.1:8080` by default)

| Method & Path | Description |
|---|---|
| `GET /healthz` | Process liveness (`200 OK`) |
| `GET /readyz` | Readiness (`200 OK` only when migrations, writable store, and schedulers are active; else `503`) |
| `GET /metrics` | Prometheus metrics (`netpulse_*`) |
| `GET /api/v1/summary?window=15m\|1h\|24h` | Deterministic quality snapshot (no LLM call) |
| `POST /api/v1/analyze?window=1h&mode=rules\|hybrid` | Generate and persist a diagnostic report |
| `GET /api/v1/diagnoses?limit=20` | Bounded persisted diagnosis history (max `100`) |
| `GET /api/v1/events?window=1h&limit=100` | Adapter, Wi-Fi, VPN, and anomaly events for timeline/Grafana annotations |
| `POST /api/v1/throughput` | Optional on-demand throughput trigger (`Authorization: Bearer <token>`, returns `202 Accepted`) |

## Prometheus & Grafana Provisioning

- Prometheus scrape configuration: `deployments/prometheus/prometheus.yml`
- Grafana datasource provisioning: `deployments/grafana/provisioning/datasources/prometheus.yml`
- Grafana dashboard provisioning: `deployments/grafana/provisioning/dashboards/netpulse.yml`
- Provisioned dashboard JSON (UID `netpulse-win-overview`): `deployments/grafana/dashboards/netpulse.json`
- Local Windows observability scripts (using `%LOCALAPPDATA%\NetPulse\observability`):
  - Start NetPulse + Prometheus (`127.0.0.1:9090`) + Grafana (`127.0.0.1:3000`): `.\deployments\windows\start-observability.ps1`
  - Stop all locally started observability processes: `.\deployments\windows\stop-observability.ps1`

## Windows Enterprise Installation & Upgrade

```powershell
# Install (elevated PowerShell)
.\deployments\windows\install.ps1 -BinaryPath .\dist\netpulse-windows-amd64.exe -ConfigSource .\configs\netpulse.example.yaml

# Upgrade with automatic backup and binary rollback on readiness failure
.\deployments\windows\upgrade.ps1 -NewBinaryPath .\dist\netpulse-windows-amd64.exe

# Uninstall (add -PurgeData to also remove %ProgramData%\NetPulse)
.\deployments\windows\uninstall.ps1
```

## Testing & Verification

```powershell
gofmt -w .
go vet ./...
go test -count=1 ./...
```

All tests run offline using local loopback servers, golden fixtures under `testdata/`, and temporary SQLite databases. Windows integration tests gracefully skip with an explicit reason when no Wi-Fi adapter or ICMP response is available.

## Known v1 Limitations

- Throughput testing is disabled by default until an administrator supplies an approved HTTPS endpoint.
- Hybrid AI summarization requires an administrator-approved HTTPS endpoint and `NETPULSE_LLM_API_KEY`; when unconfigured or unreachable, NetPulse automatically falls back to deterministic `rules_fallback` output.
- VPN detection uses non-vendor-specific interface/tunnel heuristics (`connected`, `disconnected`, `unknown`).
- Metered network detection hook is wired through `AdapterSnapshot.Metered` and defaults to `false` unless supplied by an OS network cost provider.
