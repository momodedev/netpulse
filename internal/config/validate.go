package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	httpsScheme      = "https"
	localhostLiteral = "localhost"
)

// ValidateOptions controls environment-dependent validation rules.
type ValidateOptions struct {
	ServiceMode bool
}

// Validate checks every normative configuration invariant and fails fast on error.
func Validate(cfg Config, opts ValidateOptions) error {
	if err := validateServer(cfg.Server, opts); err != nil {
		return err
	}
	if err := validateStorage(cfg.Storage); err != nil {
		return err
	}
	if err := validateProbes(cfg.Probes); err != nil {
		return err
	}
	if err := validateAnalysis(cfg.Analysis, cfg.Storage.Retention.Std()); err != nil {
		return err
	}
	if err := validateMetrics(cfg.Metrics); err != nil {
		return err
	}
	if err := validateLogging(cfg.Logging); err != nil {
		return err
	}
	return nil
}

func validateServer(s ServerConfig, opts ValidateOptions) error {
	if strings.TrimSpace(s.Listen) == "" {
		return fmt.Errorf("%w: server.listen is required", domain.ErrConfigInvalid)
	}
	host, portStr, err := net.SplitHostPort(s.Listen)
	if err != nil {
		return fmt.Errorf("%w: server.listen %q invalid host:port: %v", domain.ErrConfigInvalid, s.Listen, err)
	}
	if err := validateLoopbackHost(host); err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > MaxTCPPort {
		return fmt.Errorf("%w: server.listen port %q is invalid", domain.ErrConfigInvalid, portStr)
	}
	if opts.ServiceMode && port == 0 {
		return fmt.Errorf("%w: server.listen port 0 is forbidden in service mode", domain.ErrConfigInvalid)
	}
	if s.RequestTimeout.Std() <= 0 {
		return fmt.Errorf("%w: server.request_timeout must be positive", domain.ErrConfigInvalid)
	}
	if s.ShutdownTimeout.Std() <= 0 {
		return fmt.Errorf("%w: server.shutdown_timeout must be positive", domain.ErrConfigInvalid)
	}
	if s.MaxBodyBytes <= 0 {
		return fmt.Errorf("%w: server.max_body_bytes must be positive", domain.ErrConfigInvalid)
	}
	return nil
}

// validateLoopbackHost enforces loopback-only binding after IP/hostname parsing.
func validateLoopbackHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" || h == "*" || strings.Contains(h, "*") {
		return fmt.Errorf("%w: server.listen host %q must be a loopback address", domain.ErrConfigInvalid, host)
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsUnspecified() || !ip.IsLoopback() {
			return fmt.Errorf("%w: server.listen IP %q is not loopback", domain.ErrConfigInvalid, host)
		}
		return nil
	}
	if strings.EqualFold(h, localhostLiteral) {
		return nil
	}
	return fmt.Errorf("%w: server.listen host %q must be a loopback address or localhost", domain.ErrConfigInvalid, host)
}

func validateStorage(st StorageConfig) error {
	if strings.TrimSpace(st.Path) == "" {
		return fmt.Errorf("%w: storage.path is required", domain.ErrConfigInvalid)
	}
	if st.Retention.Std() <= 0 {
		return fmt.Errorf("%w: storage.retention must be positive", domain.ErrConfigInvalid)
	}
	if st.CleanupInterval.Std() <= 0 {
		return fmt.Errorf("%w: storage.cleanup_interval must be positive", domain.ErrConfigInvalid)
	}
	if st.BusyTimeout.Std() <= 0 {
		return fmt.Errorf("%w: storage.busy_timeout must be positive", domain.ErrConfigInvalid)
	}
	if st.BatchSize <= 0 {
		return fmt.Errorf("%w: storage.batch_size must be positive", domain.ErrConfigInvalid)
	}
	if st.BatchFlushInterval.Std() <= 0 {
		return fmt.Errorf("%w: storage.batch_flush_interval must be positive", domain.ErrConfigInvalid)
	}
	if st.RetentionChunkSize <= 0 {
		return fmt.Errorf("%w: storage.retention_chunk_size must be positive", domain.ErrConfigInvalid)
	}
	if st.ChannelCapacity <= 0 {
		return fmt.Errorf("%w: storage.channel_capacity must be positive", domain.ErrConfigInvalid)
	}
	return nil
}

func validateProbes(p ProbesConfig) error {
	if p.RTT.Interval.Std() <= 0 {
		return fmt.Errorf("%w: probes.rtt.interval must be positive", domain.ErrConfigInvalid)
	}
	if p.RTT.Timeout.Std() <= 0 {
		return fmt.Errorf("%w: probes.rtt.timeout must be positive", domain.ErrConfigInvalid)
	}
	if p.RTT.SamplesPerRun <= 0 {
		return fmt.Errorf("%w: probes.rtt.samples_per_run must be positive", domain.ErrConfigInvalid)
	}
	if p.RTT.LossWindow.Std() <= 0 {
		return fmt.Errorf("%w: probes.rtt.loss_window must be positive", domain.ErrConfigInvalid)
	}
	if len(p.RTT.Targets) == 0 {
		return fmt.Errorf("%w: probes.rtt.targets must contain at least one target", domain.ErrConfigInvalid)
	}
	seenIDs := make(map[string]struct{}, len(p.RTT.Targets))
	for i, t := range p.RTT.Targets {
		if strings.TrimSpace(t.ID) == "" {
			return fmt.Errorf("%w: probes.rtt.targets[%d].id is required", domain.ErrConfigInvalid, i)
		}
		if _, dup := seenIDs[t.ID]; dup {
			return fmt.Errorf("%w: duplicate target id %q", domain.ErrConfigInvalid, t.ID)
		}
		seenIDs[t.ID] = struct{}{}
		if strings.TrimSpace(t.Host) == "" {
			return fmt.Errorf("%w: probes.rtt.targets[%d].host is required", domain.ErrConfigInvalid, i)
		}
		switch t.Protocol {
		case domain.ProtocolTCP:
			if t.Port <= 0 || t.Port > MaxTCPPort {
				return fmt.Errorf("%w: tcp target %q requires valid port (1-%d)", domain.ErrConfigInvalid, t.ID, MaxTCPPort)
			}
		case domain.ProtocolICMP:
			// Port is unused for ICMP.
		default:
			return fmt.Errorf("%w: target %q has unsupported protocol %q", domain.ErrConfigInvalid, t.ID, t.Protocol)
		}
	}

	if p.DNS.Interval.Std() <= 0 {
		return fmt.Errorf("%w: probes.dns.interval must be positive", domain.ErrConfigInvalid)
	}
	if p.DNS.Timeout.Std() <= 0 {
		return fmt.Errorf("%w: probes.dns.timeout must be positive", domain.ErrConfigInvalid)
	}
	if len(p.DNS.Names) == 0 {
		return fmt.Errorf("%w: probes.dns.names must contain at least one name", domain.ErrConfigInvalid)
	}
	for i, name := range p.DNS.Names {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%w: probes.dns.names[%d] must not be empty", domain.ErrConfigInvalid, i)
		}
	}
	if p.DNS.Resolver != "" {
		if _, _, err := net.SplitHostPort(p.DNS.Resolver); err != nil {
			return fmt.Errorf("%w: probes.dns.resolver %q must be host:port", domain.ErrConfigInvalid, p.DNS.Resolver)
		}
	}

	if p.Adapter.Interval.Std() <= 0 {
		return fmt.Errorf("%w: probes.adapter.interval must be positive", domain.ErrConfigInvalid)
	}

	if p.Throughput.Interval.Std() <= 0 {
		return fmt.Errorf("%w: probes.throughput.interval must be positive", domain.ErrConfigInvalid)
	}
	if p.Throughput.Timeout.Std() <= 0 {
		return fmt.Errorf("%w: probes.throughput.timeout must be positive", domain.ErrConfigInvalid)
	}
	if p.Throughput.MaxBytes <= 0 {
		return fmt.Errorf("%w: probes.throughput.max_bytes must be positive", domain.ErrConfigInvalid)
	}
	if p.Throughput.MinBytes < 0 || p.Throughput.MinBytes > p.Throughput.MaxBytes {
		return fmt.Errorf("%w: probes.throughput.min_bytes must be between 0 and max_bytes", domain.ErrConfigInvalid)
	}
	if p.Throughput.StartJitterRatio < 0 || p.Throughput.StartJitterRatio > 0.5 {
		return fmt.Errorf("%w: probes.throughput.start_jitter_ratio must be in [0, 0.5]", domain.ErrConfigInvalid)
	}
	if p.Throughput.DownloadURL != "" {
		if err := validateHTTPSURL("probes.throughput.download_url", p.Throughput.DownloadURL); err != nil {
			return err
		}
	}
	if p.Throughput.UploadURL != "" {
		if err := validateHTTPSURL("probes.throughput.upload_url", p.Throughput.UploadURL); err != nil {
			return err
		}
	}
	if p.Throughput.Enabled && p.Throughput.DownloadURL == "" && p.Throughput.UploadURL == "" {
		return fmt.Errorf("%w: probes.throughput.enabled requires download_url or upload_url", domain.ErrConfigInvalid)
	}
	return nil
}

func validateAnalysis(a AnalysisConfig, retention time.Duration) error {
	if a.DefaultWindow.Std() <= 0 {
		return fmt.Errorf("%w: analysis.default_window must be positive", domain.ErrConfigInvalid)
	}
	if len(a.AllowedWindows) == 0 {
		return fmt.Errorf("%w: analysis.allowed_windows must not be empty", domain.ErrConfigInvalid)
	}

	var maxWindow time.Duration
	defaultAllowed := false
	seenWin := make(map[time.Duration]struct{}, len(a.AllowedWindows))
	for _, w := range a.AllowedWindows {
		d := w.Std()
		if d <= 0 {
			return fmt.Errorf("%w: analysis.allowed_windows must contain positive durations", domain.ErrConfigInvalid)
		}
		if _, dup := seenWin[d]; dup {
			return fmt.Errorf("%w: duplicate allowed window %s", domain.ErrConfigInvalid, w.String())
		}
		seenWin[d] = struct{}{}
		if d == a.DefaultWindow.Std() {
			defaultAllowed = true
		}
		if d > maxWindow {
			maxWindow = d
		}
	}
	if !defaultAllowed {
		return fmt.Errorf("%w: analysis.default_window %s must appear in analysis.allowed_windows", domain.ErrConfigInvalid, a.DefaultWindow.String())
	}
	if retention < maxWindow {
		return fmt.Errorf("%w: storage.retention (%s) must be >= largest analysis window (%s)", domain.ErrConfigInvalid, Duration(retention), Duration(maxWindow))
	}
	if !a.Mode.Valid() {
		return fmt.Errorf("%w: analysis.mode %q must be %q or %q", domain.ErrConfigInvalid, a.Mode, domain.AnalysisModeRules, domain.AnalysisModeHybrid)
	}
	if a.AutoInterval.Std() < 0 {
		return fmt.Errorf("%w: analysis.auto_interval must be non-negative", domain.ErrConfigInvalid)
	}
	if a.HybridCacheTTL.Std() <= 0 {
		return fmt.Errorf("%w: analysis.hybrid_cache_ttl must be positive", domain.ErrConfigInvalid)
	}
	if a.MinCoverageRatio <= 0 || a.MinCoverageRatio > 1 {
		return fmt.Errorf("%w: analysis.min_coverage_ratio must be in (0, 1]", domain.ErrConfigInvalid)
	}
	if a.StaleMultiplier <= 0 {
		return fmt.Errorf("%w: analysis.stale_multiplier must be positive", domain.ErrConfigInvalid)
	}
	if a.MaxDiagnosesLimit <= 0 {
		return fmt.Errorf("%w: analysis.max_diagnoses_limit must be positive", domain.ErrConfigInvalid)
	}

	th := a.Thresholds
	if th.DegradedRTTP95Ms <= 0 || th.UnstableRTTP95Ms < th.DegradedRTTP95Ms {
		return fmt.Errorf("%w: invalid RTT p95 thresholds", domain.ErrConfigInvalid)
	}
	if th.DegradedJitterMs <= 0 || th.UnstableJitterMs < th.DegradedJitterMs {
		return fmt.Errorf("%w: invalid jitter thresholds", domain.ErrConfigInvalid)
	}
	if th.DegradedLossRatio < 0 || th.DegradedLossRatio > 1 || th.UnstableLossRatio < th.DegradedLossRatio || th.UnstableLossRatio > 1 {
		return fmt.Errorf("%w: invalid packet loss thresholds", domain.ErrConfigInvalid)
	}
	if th.DegradedDNSP95Ms <= 0 {
		return fmt.Errorf("%w: degraded_dns_p95_ms must be positive", domain.ErrConfigInvalid)
	}
	if th.WeakWiFiSignalQuality < domain.WLANSignalQualityMin || th.WeakWiFiSignalQuality > domain.WLANSignalQualityMax {
		return fmt.Errorf("%w: weak_wifi_signal_quality must be in [0, 100]", domain.ErrConfigInvalid)
	}

	if !a.LLM.AuthMode.Valid() {
		return fmt.Errorf("%w: analysis.llm.auth_mode %q must be %q or %q", domain.ErrConfigInvalid, a.LLM.AuthMode, LLMAuthModeEntraID, LLMAuthModeAPIKey)
	}
	if !a.LLM.APIStyle.Valid() {
		return fmt.Errorf("%w: analysis.llm.api_style %q must be %q, %q, or %q", domain.ErrConfigInvalid, a.LLM.APIStyle, LLMAPIStyleAuto, LLMAPIStyleResponses, LLMAPIStyleChatCompletions)
	}
	if a.LLM.AuthMode == LLMAuthModeEntraID {
		if err := validateHTTPSURL("analysis.llm.entra_scope", a.LLM.EntraScope); err != nil {
			return err
		}
	}
	if a.LLM.APIKeyEnv != "" && !strings.HasPrefix(a.LLM.APIKeyEnv, EnvPrefix) {
		return fmt.Errorf("%w: analysis.llm.api_key_env %q must start with %q", domain.ErrConfigInvalid, a.LLM.APIKeyEnv, EnvPrefix)
	}
	if a.LLM.Timeout.Std() <= 0 {
		return fmt.Errorf("%w: analysis.llm.timeout must be positive", domain.ErrConfigInvalid)
	}
	if a.LLM.Endpoint != "" {
		if err := validateHTTPSURL("analysis.llm.endpoint", a.LLM.Endpoint); err != nil {
			return err
		}
	}
	return nil
}

func validateMetrics(m MetricsConfig) error {
	if err := validateBuckets("metrics.rtt_buckets_seconds", m.RTTBucketsSeconds); err != nil {
		return err
	}
	return validateBuckets("metrics.dns_buckets_seconds", m.DNSBucketsSeconds)
}

func validateBuckets(field string, buckets []float64) error {
	if len(buckets) == 0 {
		return fmt.Errorf("%w: %s must not be empty", domain.ErrConfigInvalid, field)
	}
	for i, b := range buckets {
		if b <= 0 {
			return fmt.Errorf("%w: %s[%d] must be positive", domain.ErrConfigInvalid, field, i)
		}
		if i > 0 && b <= buckets[i-1] {
			return fmt.Errorf("%w: %s must be strictly increasing", domain.ErrConfigInvalid, field)
		}
	}
	return nil
}

func validateLogging(l LoggingConfig) error {
	if l.MaxFileBytes <= 0 {
		return fmt.Errorf("%w: logging.max_file_bytes must be positive", domain.ErrConfigInvalid)
	}
	if l.MaxBackups < 0 {
		return fmt.Errorf("%w: logging.max_backups must be non-negative", domain.ErrConfigInvalid)
	}
	return nil
}

func validateHTTPSURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %s invalid URL: %v", domain.ErrConfigInvalid, field, err)
	}
	if !strings.EqualFold(u.Scheme, httpsScheme) {
		return fmt.Errorf("%w: %s must use https scheme, got %q", domain.ErrConfigInvalid, field, u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%w: %s must include a host", domain.ErrConfigInvalid, field)
	}
	return nil
}
