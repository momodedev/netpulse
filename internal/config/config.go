package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
	"gopkg.in/yaml.v3"
)

// Application naming and environment variable prefix constants.
const (
	AppName        = "NetPulse"
	EnvPrefix      = "NETPULSE_"
	EnvProgramData = "ProgramData"
	EnvLLMAPIKey   = EnvPrefix + "LLM_API_KEY"
	EnvConfigPath  = EnvPrefix + "CONFIG"

	DefaultConfigFilename = "netpulse.yaml"
	DefaultDBFilename     = "netpulse.db"
	DefaultTokenFilename  = "api.token"
	DefaultSaltFilename   = "privacy.salt"
	DefaultLogsSubdir     = "logs"
	DefaultLogFilename    = "netpulse.log"

	DefaultLoopbackHost = "127.0.0.1"
	DefaultListenPort   = 8080
)

// Default operational durations, limits, and proposed threshold defaults.
// All values are exposed through Config so every environment can tune them.
const (
	DefaultRequestTimeout     = 20 * time.Second
	DefaultShutdownTimeout    = 10 * time.Second
	DefaultMaxBodyBytes       = 1 << 20 // 1 MiB
	DefaultRetention          = 7 * 24 * time.Hour
	DefaultCleanupInterval    = 1 * time.Hour
	DefaultBusyTimeout        = 5 * time.Second
	DefaultBatchSize          = 100
	DefaultBatchFlushInterval = 1 * time.Second
	DefaultRetentionChunkSize = 5000
	DefaultChannelCapacity    = 1024

	DefaultRTTInterval      = 5 * time.Second
	DefaultRTTTimeout       = 2 * time.Second
	DefaultRTTSamplesPerRun = 1
	DefaultRTTLossWindow    = 5 * time.Minute
	DefaultTCPPort          = 443

	DefaultDNSInterval      = 15 * time.Second
	DefaultDNSTimeout       = 3 * time.Second
	DefaultSystemResolverID = "system"

	DefaultAdapterInterval = 10 * time.Second

	DefaultThroughputInterval     = 15 * time.Minute
	DefaultThroughputMaxBytes     = 25_000_000
	DefaultThroughputMinBytes     = 64 * 1024
	DefaultThroughputWarmupBytes  = 128 * 1024
	DefaultThroughputTimeout      = 30 * time.Second
	DefaultThroughputJitterRatio  = 0.10
	DefaultThroughputMaxRedirects = 3

	DefaultAnalysisWindow          = 1 * time.Hour
	DefaultAutoAnalysisInterval    = 0 * time.Second
	DefaultAutoAnalysisStartupWait = 10 * time.Second
	DefaultHybridCacheTTL          = 60 * time.Second
	DefaultMinCoverageRatio        = 0.50
	DefaultStaleMultiplier         = 3
	DefaultMaxDiagnosesLimit       = 100
	DefaultDiagnosesPageSize       = 20
	DefaultMaxLLMSummaryChars      = 600
	DefaultMaxLLMResponseBytes     = 64 * 1024

	DefaultDegradedRTTP95Ms        = 80.0
	DefaultUnstableRTTP95Ms        = 150.0
	DefaultDegradedJitterMs        = 20.0
	DefaultUnstableJitterMs        = 40.0
	DefaultDegradedLossRatio       = 0.01
	DefaultUnstableLossRatio       = 0.03
	DefaultDegradedDNSP95Ms        = 250.0
	DefaultDegradedDNSFailureRatio = 0.05
	DefaultWeakWiFiSignalQuality   = 45
	DefaultFallingWiFiSignalDelta  = 15
	DefaultLowThroughputMbps       = 15.0
	DefaultHealthyLinkRateBps      = 100_000_000

	DefaultLLMTimeout      = 15 * time.Second
	DefaultEntraAIScope    = "https://ai.azure.com/.default"
	DefaultLogLevel        = "info"
	DefaultLogMaxFileBytes = 10 * 1024 * 1024
	DefaultLogMaxBackups   = 5

	HoursPerDay      = 24
	SecondsPerMinute = 60
	MaxTCPPort       = 65535
)

// DefaultAllowedWindows returns the default permitted analysis windows.
func DefaultAllowedWindows() []Duration {
	return []Duration{
		Duration(15 * time.Minute),
		Duration(1 * time.Hour),
		Duration(24 * time.Hour),
	}
}

// DefaultRTTBucketsSeconds returns the default histogram bucket boundaries (5ms to 5s).
func DefaultRTTBucketsSeconds() []float64 {
	return []float64{0.005, 0.01, 0.025, 0.05, 0.08, 0.15, 0.3, 0.5, 1.0, 2.5, 5.0}
}

// DefaultDNSBucketsSeconds returns the default DNS latency histogram buckets (5ms to 5s).
func DefaultDNSBucketsSeconds() []float64 {
	return []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0}
}

// Duration wraps time.Duration with YAML/JSON support for day suffixes (e.g. "7d").
type Duration time.Duration

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// String formats the duration using standard Go duration format (or days when exact).
func (d Duration) String() string {
	td := time.Duration(d)
	day := HoursPerDay * time.Hour
	if td > 0 && td%day == 0 && td >= 2*day {
		return fmt.Sprintf("%dd", td/day)
	}
	return td.String()
}

// ParseDuration parses a duration string supporting standard Go units plus "d" (days).
func ParseDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%w: empty duration", domain.ErrConfigInvalid)
	}
	if strings.HasSuffix(s, "d") && !strings.HasSuffix(s, "nd") {
		numStr := strings.TrimSuffix(s, "d")
		days, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return 0, fmt.Errorf("%w: invalid day duration %q: %v", domain.ErrConfigInvalid, raw, err)
		}
		return time.Duration(days * float64(HoursPerDay*time.Hour)), nil
	}
	td, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid duration %q: %v", domain.ErrConfigInvalid, raw, err)
	}
	return td, nil
}

// UnmarshalYAML decodes YAML string durations including "d" suffix.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("%w: duration must be a string: %v", domain.ErrConfigInvalid, err)
	}
	td, err := ParseDuration(raw)
	if err != nil {
		return err
	}
	*d = Duration(td)
	return nil
}

// MarshalYAML encodes Duration as a YAML string.
func (d Duration) MarshalYAML() (any, error) {
	return d.String(), nil
}

// MarshalJSON encodes Duration as a JSON string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

// DefaultDataDir resolves the OS-appropriate persistent data directory using
// ProgramData on Windows (when set), falling back to os.UserConfigDir or os.TempDir.
func DefaultDataDir() string {
	if pd := strings.TrimSpace(os.Getenv(EnvProgramData)); pd != "" {
		return filepath.Join(pd, AppName)
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, AppName)
	}
	return filepath.Join(os.TempDir(), AppName)
}

// DefaultConfigPath returns the default configuration file path.
func DefaultConfigPath() string {
	return filepath.Join(DefaultDataDir(), DefaultConfigFilename)
}

// Config is the root configuration contract for NetPulse.
type Config struct {
	Server   ServerConfig   `yaml:"server" json:"server"`
	Storage  StorageConfig  `yaml:"storage" json:"storage"`
	Probes   ProbesConfig   `yaml:"probes" json:"probes"`
	Analysis AnalysisConfig `yaml:"analysis" json:"analysis"`
	Metrics  MetricsConfig  `yaml:"metrics" json:"metrics"`
	Privacy  PrivacyConfig  `yaml:"privacy" json:"privacy"`
	Logging  LoggingConfig  `yaml:"logging" json:"logging"`
}

// ServerConfig configures the loopback HTTP server.
type ServerConfig struct {
	Listen          string   `yaml:"listen" json:"listen"`
	RequestTimeout  Duration `yaml:"request_timeout" json:"request_timeout"`
	ShutdownTimeout Duration `yaml:"shutdown_timeout" json:"shutdown_timeout"`
	MaxBodyBytes    int64    `yaml:"max_body_bytes" json:"max_body_bytes"`
	AuthTokenPath   string   `yaml:"auth_token_path" json:"auth_token_path"`
}

// StorageConfig configures SQLite persistence, batching, and retention.
type StorageConfig struct {
	Path               string   `yaml:"path" json:"path"`
	Retention          Duration `yaml:"retention" json:"retention"`
	CleanupInterval    Duration `yaml:"cleanup_interval" json:"cleanup_interval"`
	BusyTimeout        Duration `yaml:"busy_timeout" json:"busy_timeout"`
	BatchSize          int      `yaml:"batch_size" json:"batch_size"`
	BatchFlushInterval Duration `yaml:"batch_flush_interval" json:"batch_flush_interval"`
	RetentionChunkSize int      `yaml:"retention_chunk_size" json:"retention_chunk_size"`
	ChannelCapacity    int      `yaml:"channel_capacity" json:"channel_capacity"`
}

// ProbesConfig groups all probe family configurations.
type ProbesConfig struct {
	RTT        RTTProbeConfig        `yaml:"rtt" json:"rtt"`
	DNS        DNSProbeConfig        `yaml:"dns" json:"dns"`
	Adapter    AdapterProbeConfig    `yaml:"adapter" json:"adapter"`
	Throughput ThroughputProbeConfig `yaml:"throughput" json:"throughput"`
}

// RTTTarget defines a single TCP or optional ICMP latency target.
type RTTTarget struct {
	ID        string          `yaml:"id" json:"id"`
	Host      string          `yaml:"host" json:"host"`
	Port      int             `yaml:"port" json:"port"`
	Protocol  domain.Protocol `yaml:"protocol" json:"protocol"`
	Optional  bool            `yaml:"optional" json:"optional"`
	Corporate bool            `yaml:"corporate" json:"corporate"`
}

// RTTProbeConfig configures RTT/loss/jitter probing.
type RTTProbeConfig struct {
	Interval      Duration    `yaml:"interval" json:"interval"`
	Timeout       Duration    `yaml:"timeout" json:"timeout"`
	SamplesPerRun int         `yaml:"samples_per_run" json:"samples_per_run"`
	LossWindow    Duration    `yaml:"loss_window" json:"loss_window"`
	Targets       []RTTTarget `yaml:"targets" json:"targets"`
}

// DNSProbeConfig configures DNS lookup probing.
type DNSProbeConfig struct {
	Interval   Duration `yaml:"interval" json:"interval"`
	Timeout    Duration `yaml:"timeout" json:"timeout"`
	Names      []string `yaml:"names" json:"names"`
	Resolver   string   `yaml:"resolver" json:"resolver"`
	ResolverID string   `yaml:"resolver_id" json:"resolver_id"`
}

// AdapterProbeConfig configures local adapter/Wi-Fi/VPN polling.
type AdapterProbeConfig struct {
	Interval Duration `yaml:"interval" json:"interval"`
}

// ThroughputProbeConfig configures controlled HTTPS throughput testing.
type ThroughputProbeConfig struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	Interval               Duration `yaml:"interval" json:"interval"`
	DownloadURL            string   `yaml:"download_url" json:"download_url"`
	UploadURL              string   `yaml:"upload_url" json:"upload_url"`
	MaxBytes               int64    `yaml:"max_bytes" json:"max_bytes"`
	MinBytes               int64    `yaml:"min_bytes" json:"min_bytes"`
	WarmupBytes            int64    `yaml:"warmup_bytes" json:"warmup_bytes"`
	Timeout                Duration `yaml:"timeout" json:"timeout"`
	StartJitterRatio       float64  `yaml:"start_jitter_ratio" json:"start_jitter_ratio"`
	AllowCrossHostRedirect bool     `yaml:"allow_cross_host_redirect" json:"allow_cross_host_redirect"`
	CABundlePath           string   `yaml:"ca_bundle_path" json:"ca_bundle_path"`
}

// ThresholdsConfig holds all configurable quality thresholds.
type ThresholdsConfig struct {
	DegradedRTTP95Ms        float64 `yaml:"degraded_rtt_p95_ms" json:"degraded_rtt_p95_ms"`
	UnstableRTTP95Ms        float64 `yaml:"unstable_rtt_p95_ms" json:"unstable_rtt_p95_ms"`
	DegradedJitterMs        float64 `yaml:"degraded_jitter_ms" json:"degraded_jitter_ms"`
	UnstableJitterMs        float64 `yaml:"unstable_jitter_ms" json:"unstable_jitter_ms"`
	DegradedLossRatio       float64 `yaml:"degraded_loss_ratio" json:"degraded_loss_ratio"`
	UnstableLossRatio       float64 `yaml:"unstable_loss_ratio" json:"unstable_loss_ratio"`
	DegradedDNSP95Ms        float64 `yaml:"degraded_dns_p95_ms" json:"degraded_dns_p95_ms"`
	DegradedDNSFailureRatio float64 `yaml:"degraded_dns_failure_ratio" json:"degraded_dns_failure_ratio"`
	WeakWiFiSignalQuality   int     `yaml:"weak_wifi_signal_quality" json:"weak_wifi_signal_quality"`
	FallingWiFiSignalDelta  int     `yaml:"falling_wifi_signal_delta" json:"falling_wifi_signal_delta"`
	LowThroughputMbps       float64 `yaml:"low_throughput_mbps" json:"low_throughput_mbps"`
	HealthyLinkRateBps      uint64  `yaml:"healthy_link_rate_bps" json:"healthy_link_rate_bps"`
}

// LLMAuthMode selects how the optional LLM client authenticates to the endpoint.
type LLMAuthMode string

const (
	LLMAuthModeEntraID LLMAuthMode = "entra_id"
	LLMAuthModeAPIKey  LLMAuthMode = "api_key"
)

// Valid reports whether m is a supported LLMAuthMode.
func (m LLMAuthMode) Valid() bool {
	return m == LLMAuthModeEntraID || m == LLMAuthModeAPIKey
}

// LLMAPIStyle selects the request/response wire format for the LLM endpoint.
type LLMAPIStyle string

const (
	LLMAPIStyleAuto            LLMAPIStyle = "auto"
	LLMAPIStyleResponses       LLMAPIStyle = "responses"
	LLMAPIStyleChatCompletions LLMAPIStyle = "chat_completions"
)

// Valid reports whether s is a supported LLMAPIStyle.
func (s LLMAPIStyle) Valid() bool {
	return s == LLMAPIStyleAuto || s == LLMAPIStyleResponses || s == LLMAPIStyleChatCompletions
}

// LLMConfig configures the optional HTTPS LLM augmentation client.
type LLMConfig struct {
	Endpoint         string      `yaml:"endpoint" json:"endpoint"`
	Model            string      `yaml:"model" json:"model"`
	AuthMode         LLMAuthMode `yaml:"auth_mode" json:"auth_mode"`
	EntraScope       string      `yaml:"entra_scope" json:"entra_scope"`
	EntraTenantID    string      `yaml:"entra_tenant_id" json:"entra_tenant_id"`
	APIStyle         LLMAPIStyle `yaml:"api_style" json:"api_style"`
	APIKeyEnv        string      `yaml:"api_key_env" json:"api_key_env"`
	Timeout          Duration    `yaml:"timeout" json:"timeout"`
	SendNetworkNames bool        `yaml:"send_network_names" json:"send_network_names"`
	CABundlePath     string      `yaml:"ca_bundle_path" json:"ca_bundle_path"`
	// ResolvedAPIKey is populated exclusively from the environment at startup and never serialized.
	ResolvedAPIKey string `yaml:"-" json:"-"`
}

// AnalysisConfig configures deterministic and hybrid diagnosis behavior.
type AnalysisConfig struct {
	DefaultWindow       Duration            `yaml:"default_window" json:"default_window"`
	AllowedWindows      []Duration          `yaml:"allowed_windows" json:"allowed_windows"`
	Mode                domain.AnalysisMode `yaml:"mode" json:"mode"`
	AutoInterval        Duration            `yaml:"auto_interval" json:"auto_interval"`
	Thresholds          ThresholdsConfig    `yaml:"thresholds" json:"thresholds"`
	LLM                 LLMConfig           `yaml:"llm" json:"llm"`
	HybridCacheTTL      Duration            `yaml:"hybrid_cache_ttl" json:"hybrid_cache_ttl"`
	MinCoverageRatio    float64             `yaml:"min_coverage_ratio" json:"min_coverage_ratio"`
	StaleMultiplier     int                 `yaml:"stale_multiplier" json:"stale_multiplier"`
	MaxDiagnosesLimit   int                 `yaml:"max_diagnoses_limit" json:"max_diagnoses_limit"`
	MaxLLMSummaryChars  int                 `yaml:"max_llm_summary_chars" json:"max_llm_summary_chars"`
	MaxLLMResponseBytes int64               `yaml:"max_llm_response_bytes" json:"max_llm_response_bytes"`
}

// MetricsConfig configures startup-only Prometheus histogram buckets.
type MetricsConfig struct {
	RTTBucketsSeconds []float64 `yaml:"rtt_buckets_seconds" json:"rtt_buckets_seconds"`
	DNSBucketsSeconds []float64 `yaml:"dns_buckets_seconds" json:"dns_buckets_seconds"`
}

// PrivacyConfig controls retention of sensitive Wi-Fi/network identifiers.
type PrivacyConfig struct {
	PersistSSID            bool   `yaml:"persist_ssid" json:"persist_ssid"`
	PersistBSSID           bool   `yaml:"persist_bssid" json:"persist_bssid"`
	StableHashNetworkNames bool   `yaml:"stable_hash_network_names" json:"stable_hash_network_names"`
	SaltPath               string `yaml:"salt_path" json:"salt_path"`
}

// LoggingConfig controls structured rotating JSON logs.
type LoggingConfig struct {
	Level        string `yaml:"level" json:"level"`
	Dir          string `yaml:"dir" json:"dir"`
	MaxFileBytes int64  `yaml:"max_file_bytes" json:"max_file_bytes"`
	MaxBackups   int    `yaml:"max_backups" json:"max_backups"`
}

// Default returns a Config populated with proposed defaults and OS-derived paths.
// Probe targets and DNS names remain empty until supplied by the deployment YAML.
func Default() Config {
	dataDir := DefaultDataDir()
	return Config{
		Server: ServerConfig{
			Listen:          net.JoinHostPort(DefaultLoopbackHost, strconv.Itoa(DefaultListenPort)),
			RequestTimeout:  Duration(DefaultRequestTimeout),
			ShutdownTimeout: Duration(DefaultShutdownTimeout),
			MaxBodyBytes:    DefaultMaxBodyBytes,
			AuthTokenPath:   filepath.Join(dataDir, DefaultTokenFilename),
		},
		Storage: StorageConfig{
			Path:               filepath.Join(dataDir, DefaultDBFilename),
			Retention:          Duration(DefaultRetention),
			CleanupInterval:    Duration(DefaultCleanupInterval),
			BusyTimeout:        Duration(DefaultBusyTimeout),
			BatchSize:          DefaultBatchSize,
			BatchFlushInterval: Duration(DefaultBatchFlushInterval),
			RetentionChunkSize: DefaultRetentionChunkSize,
			ChannelCapacity:    DefaultChannelCapacity,
		},
		Probes: ProbesConfig{
			RTT: RTTProbeConfig{
				Interval:      Duration(DefaultRTTInterval),
				Timeout:       Duration(DefaultRTTTimeout),
				SamplesPerRun: DefaultRTTSamplesPerRun,
				LossWindow:    Duration(DefaultRTTLossWindow),
			},
			DNS: DNSProbeConfig{
				Interval:   Duration(DefaultDNSInterval),
				Timeout:    Duration(DefaultDNSTimeout),
				ResolverID: DefaultSystemResolverID,
			},
			Adapter: AdapterProbeConfig{
				Interval: Duration(DefaultAdapterInterval),
			},
			Throughput: ThroughputProbeConfig{
				Enabled:          false,
				Interval:         Duration(DefaultThroughputInterval),
				MaxBytes:         DefaultThroughputMaxBytes,
				MinBytes:         DefaultThroughputMinBytes,
				WarmupBytes:      DefaultThroughputWarmupBytes,
				Timeout:          Duration(DefaultThroughputTimeout),
				StartJitterRatio: DefaultThroughputJitterRatio,
			},
		},
		Analysis: AnalysisConfig{
			DefaultWindow:  Duration(DefaultAnalysisWindow),
			AllowedWindows: DefaultAllowedWindows(),
			Mode:           domain.AnalysisModeRules,
			Thresholds: ThresholdsConfig{
				DegradedRTTP95Ms:        DefaultDegradedRTTP95Ms,
				UnstableRTTP95Ms:        DefaultUnstableRTTP95Ms,
				DegradedJitterMs:        DefaultDegradedJitterMs,
				UnstableJitterMs:        DefaultUnstableJitterMs,
				DegradedLossRatio:       DefaultDegradedLossRatio,
				UnstableLossRatio:       DefaultUnstableLossRatio,
				DegradedDNSP95Ms:        DefaultDegradedDNSP95Ms,
				DegradedDNSFailureRatio: DefaultDegradedDNSFailureRatio,
				WeakWiFiSignalQuality:   DefaultWeakWiFiSignalQuality,
				FallingWiFiSignalDelta:  DefaultFallingWiFiSignalDelta,
				LowThroughputMbps:       DefaultLowThroughputMbps,
				HealthyLinkRateBps:      DefaultHealthyLinkRateBps,
			},
			LLM: LLMConfig{
				AuthMode:         LLMAuthModeEntraID,
				EntraScope:       DefaultEntraAIScope,
				APIStyle:         LLMAPIStyleAuto,
				APIKeyEnv:        EnvLLMAPIKey,
				Timeout:          Duration(DefaultLLMTimeout),
				SendNetworkNames: false,
			},
			HybridCacheTTL:      Duration(DefaultHybridCacheTTL),
			MinCoverageRatio:    DefaultMinCoverageRatio,
			StaleMultiplier:     DefaultStaleMultiplier,
			MaxDiagnosesLimit:   DefaultMaxDiagnosesLimit,
			MaxLLMSummaryChars:  DefaultMaxLLMSummaryChars,
			MaxLLMResponseBytes: DefaultMaxLLMResponseBytes,
		},
		Metrics: MetricsConfig{
			RTTBucketsSeconds: DefaultRTTBucketsSeconds(),
			DNSBucketsSeconds: DefaultDNSBucketsSeconds(),
		},
		Privacy: PrivacyConfig{
			PersistSSID:            false,
			PersistBSSID:           false,
			StableHashNetworkNames: true,
			SaltPath:               filepath.Join(dataDir, DefaultSaltFilename),
		},
		Logging: LoggingConfig{
			Level:        DefaultLogLevel,
			Dir:          filepath.Join(dataDir, DefaultLogsSubdir),
			MaxFileBytes: DefaultLogMaxFileBytes,
			MaxBackups:   DefaultLogMaxBackups,
		},
	}
}

// Redacted returns a copy of Config guaranteed to omit secrets for safe startup logging.
func (c Config) Redacted() Config {
	cp := c
	cp.Analysis.LLM.ResolvedAPIKey = ""
	return cp
}

// DigestSHA256 computes a deterministic SHA-256 hex digest of the effective non-secret config.
func (c Config) DigestSHA256() (string, error) {
	redacted := c.Redacted()
	raw, err := json.Marshal(redacted)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
