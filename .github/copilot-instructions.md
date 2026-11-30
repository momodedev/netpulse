# Copilot Coding Instructions — NetPulse for Windows 11 Enterprise

1. **No hard-coding:**
   - Never embed external hostnames, ports, API keys, DSNs, or tokens in `.go` files. Load runtime settings from validated YAML config and secrets exclusively from `NETPULSE_`-prefixed environment variables.
   - Replace magic numbers and magic strings with typed constants or `iota` enums.
   - Build filesystem paths with `path/filepath` and OS helpers (`os.Getenv("ProgramData")`, `os.UserConfigDir`, `os.TempDir`), never literal slash strings.
   - Construct URLs with `net/url` and `net.JoinHostPort`, and use parameterized SQL (`?` placeholders) exclusively.
   - Embed static SQL migrations with `//go:embed`.
   - Consolidate routes, error codes, metric names, and enum definitions in one canonical package.
2. **Dependency injection & isolation:**
   - Wire config, logger, store, Prometheus registry, aggregator, scheduler, and analyzer from `main`/`service.NewApp`; do not use package-global state.
   - Keep platform-specific Windows APIs behind interfaces and explicit `//go:build windows` / `//go:build !windows` tags.
3. **Security & privacy:**
   - Enforce loopback-only binding (`127.0.0.1`, `::1`, `localhost`) and refuse port `0` in service mode.
   - Enforce HTTPS-only for throughput and LLM endpoints.
   - Never expose interface GUIDs, SSIDs, BSSIDs, IP addresses, or usernames in Prometheus labels or default LLM payloads.
   - Require the ACL-protected bearer token for mutation-style local endpoints (`POST /api/v1/throughput`).
4. **Testing & verification:**
   - Every vertical slice must pass `gofmt`, `go vet ./...`, and `go test ./...` without requiring Internet access.
   - Use typed sentinel errors (`errors.Is`) rather than string matching in tests.
   - Update README, example config, migrations, dashboard JSON, and fixtures whenever an API, metric, schema, or threshold changes.
