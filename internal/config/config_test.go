package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/netpulse/netpulse-win/internal/domain"
)

const validMinimalYAML = `
server:
  listen: "127.0.0.1:8080"
  request_timeout: 20s
  shutdown_timeout: 10s
storage:
  path: "test.db"
  retention: 7d
  cleanup_interval: 1h
  busy_timeout: 5s
probes:
  rtt:
    interval: 5s
    timeout: 2s
    samples_per_run: 1
    loss_window: 5m
    targets:
      - {id: "corp-edge", host: "example.corp", port: 443, protocol: "tcp"}
      - {id: "dns-path", host: "1.1.1.1", protocol: "icmp", optional: true}
  dns:
    interval: 15s
    timeout: 3s
    names: ["example.corp"]
  adapter:
    interval: 10s
  throughput:
    enabled: false
    interval: 15m
    download_url: ""
    upload_url: ""
    max_bytes: 25000000
    timeout: 30s
analysis:
  default_window: 1h
  allowed_windows: [15m, 1h, 24h]
  mode: "rules"
  thresholds:
    degraded_rtt_p95_ms: 80
    unstable_rtt_p95_ms: 150
    degraded_jitter_ms: 20
    unstable_jitter_ms: 40
    degraded_loss_ratio: 0.01
    unstable_loss_ratio: 0.03
    degraded_dns_p95_ms: 250
  llm:
    endpoint: ""
    model: ""
    api_key_env: "NETPULSE_LLM_API_KEY"
    timeout: 15s
    send_network_names: false
privacy:
  persist_ssid: false
  persist_bssid: false
  stable_hash_network_names: true
`

func TestLoadBytesValidAndSecretRedaction(t *testing.T) {
	secretVal := "sk-super-secret-value"
	cfg, err := LoadBytes([]byte(validMinimalYAML), LoadOptions{
		ServiceMode: true,
		LookupEnv: func(k string) (string, bool) {
			if k == EnvLLMAPIKey {
				return secretVal, true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Analysis.LLM.ResolvedAPIKey != secretVal {
		t.Fatalf("expected secret resolved from env")
	}
	redacted := cfg.Redacted()
	if redacted.Analysis.LLM.ResolvedAPIKey != "" {
		t.Fatalf("expected redacted config to omit API key")
	}
	d1, err := cfg.DigestSHA256()
	if err != nil || len(d1) != 64 {
		t.Fatalf("unexpected digest: %q err=%v", d1, err)
	}
	// Digest must not depend on the secret.
	cfg2 := cfg
	cfg2.Analysis.LLM.ResolvedAPIKey = "different-secret"
	d2, err := cfg2.DigestSHA256()
	if err != nil || d1 != d2 {
		t.Fatalf("digest must exclude secrets: %q != %q", d1, d2)
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(string) string
		serviceMode bool
	}{
		{
			name:   "unknown yaml key",
			mutate: func(s string) string { return s + "\nunknown_section: true\n" },
		},
		{
			name:   "public bind 0.0.0.0",
			mutate: func(s string) string { return strings.Replace(s, "127.0.0.1:8080", "0.0.0.0:8080", 1) },
		},
		{
			name:   "public bind ipv6 wildcard",
			mutate: func(s string) string { return strings.Replace(s, "127.0.0.1:8080", "[::]:8080", 1) },
		},
		{
			name:        "port 0 in service mode",
			mutate:      func(s string) string { return strings.Replace(s, "127.0.0.1:8080", "127.0.0.1:0", 1) },
			serviceMode: true,
		},
		{
			name:   "duplicate target id",
			mutate: func(s string) string { return strings.Replace(s, `id: "dns-path"`, `id: "corp-edge"`, 1) },
		},
		{
			name: "http scheme rejected for llm",
			mutate: func(s string) string {
				return strings.Replace(s, `endpoint: ""`, `endpoint: "http://example.com/v1"`, 1)
			},
		},
		{
			name: "http scheme rejected for throughput",
			mutate: func(s string) string {
				return strings.Replace(s, `download_url: ""`, `download_url: "http://example.com/dl"`, 1)
			},
		},
		{
			name:   "retention shorter than largest window",
			mutate: func(s string) string { return strings.Replace(s, "retention: 7d", "retention: 12h", 1) },
		},
		{
			name:   "api_key_env missing prefix",
			mutate: func(s string) string { return strings.Replace(s, "NETPULSE_LLM_API_KEY", "OPENAI_API_KEY", 1) },
		},
		{
			name:   "invalid duration",
			mutate: func(s string) string { return strings.Replace(s, "interval: 5s", "interval: notaduration", 1) },
		},
		{
			name: "invalid llm auth_mode",
			mutate: func(s string) string {
				return strings.Replace(s, `model: ""`, "model: \"\"\n    auth_mode: \"basic\"", 1)
			},
		},
		{
			name: "invalid llm api_style",
			mutate: func(s string) string {
				return strings.Replace(s, `model: ""`, "model: \"\"\n    api_style: \"legacy\"", 1)
			},
		},
		{
			name: "http entra_scope rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `model: ""`, "model: \"\"\n    entra_scope: \"http://ai.azure.com/.default\"", 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.mutate(validMinimalYAML)), LoadOptions{ServiceMode: tc.serviceMode})
			if !errors.Is(err, domain.ErrConfigInvalid) {
				t.Fatalf("expected ErrConfigInvalid for %s, got %v", tc.name, err)
			}
		})
	}
}

func FuzzLoadBytes(f *testing.F) {
	f.Add([]byte(validMinimalYAML))
	f.Add([]byte("server:\n  listen: 127.0.0.1:0\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = LoadBytes(data, LoadOptions{ServiceMode: true})
	})
}
