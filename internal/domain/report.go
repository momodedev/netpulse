package domain

import (
	"errors"
	"time"
)

// Status represents the overall network quality assessment.
type Status string

const (
	StatusHealthy  Status = "healthy"
	StatusDegraded Status = "degraded"
	StatusUnstable Status = "unstable"
	StatusUnknown  Status = "unknown"
)

// Valid reports whether s is a defined Status value.
func (s Status) Valid() bool {
	switch s {
	case StatusHealthy, StatusDegraded, StatusUnstable, StatusUnknown:
		return true
	default:
		return false
	}
}

// AnalysisMode selects deterministic rules-only vs optional LLM-assisted hybrid diagnosis.
type AnalysisMode string

const (
	AnalysisModeRules  AnalysisMode = "rules"
	AnalysisModeHybrid AnalysisMode = "hybrid"
)

// Valid reports whether m is a defined AnalysisMode value.
func (m AnalysisMode) Valid() bool {
	return m == AnalysisModeRules || m == AnalysisModeHybrid
}

// CauseCode identifies the primary deterministic root-cause classification.
type CauseCode string

const (
	CauseHealthy                  CauseCode = "healthy"
	CauseWiFiInstability          CauseCode = "wifi_instability"
	CauseDNSPath                  CauseCode = "dns_path"
	CauseVPNOrCorporatePath       CauseCode = "vpn_or_corporate_path"
	CauseLossOrLatencyInstability CauseCode = "loss_or_latency_instability"
	CauseRemoteOrBandwidth        CauseCode = "remote_or_bandwidth_constraint"
	CauseUndetermined             CauseCode = "undetermined"
	CauseInsufficientData         CauseCode = "insufficient_data"
)

// GeneratedBy records whether the report came purely from rules, rules+llm, or fallback.
type GeneratedBy string

const (
	GeneratedByRules         GeneratedBy = "rules"
	GeneratedByRulesPlusLLM  GeneratedBy = "rules+llm"
	GeneratedByRulesFallback GeneratedBy = "rules_fallback"
)

// FindingCode identifies exact deterministic metric findings.
type FindingCode string

const (
	FindingRTTP95High          FindingCode = "rtt_p95_high"
	FindingRTTP95Unstable      FindingCode = "rtt_p95_unstable"
	FindingJitterHigh          FindingCode = "jitter_high"
	FindingJitterUnstable      FindingCode = "jitter_unstable"
	FindingPacketLossHigh      FindingCode = "packet_loss_high"
	FindingPacketLossUnstable  FindingCode = "packet_loss_unstable"
	FindingDNSP95High          FindingCode = "dns_p95_high"
	FindingDNSFailureRateHigh  FindingCode = "dns_failure_rate_high"
	FindingWiFiSignalWeak      FindingCode = "wifi_signal_weak"
	FindingWiFiSignalFalling   FindingCode = "wifi_signal_falling"
	FindingWiFiRoamingDetected FindingCode = "wifi_roaming_detected"
	FindingVPNTransitionCorr   FindingCode = "vpn_transition_correlated"
	FindingCorpTargetIsolated  FindingCode = "corporate_target_isolated"
	FindingThroughputLow       FindingCode = "throughput_low"
	FindingCoverageLow         FindingCode = "data_coverage_low"
	FindingProbesStale         FindingCode = "probes_stale"
)

// Window describes the UTC time range covered by an analysis or summary.
type Window struct {
	Start    time.Time
	End      time.Time
	Duration time.Duration
}

// Finding records a single quantitative piece of evidence with its threshold.
type Finding struct {
	Code       FindingCode
	Value      float64
	Unit       Unit
	Threshold  float64
	Subject    string
	ObservedAt time.Time
}

// DataQuality summarizes sample completeness and freshness for a window.
type DataQuality struct {
	CoverageRatio float64
	Attempts      int
	Failures      int
	Stale         bool
}

// ModelInfo describes optional LLM provider metadata when supplied by the endpoint.
type ModelInfo struct {
	Provider       string
	Model          string
	FallbackReason string
}

// Report is the complete diagnostic output produced by the analyzer.
type Report struct {
	ID            string
	CreatedAt     time.Time
	Window        Window
	Status        Status
	LikelyCause   CauseCode
	Confidence    float64
	Summary       string
	Findings      []Finding
	Suggestions   []string
	SuggestionIDs []string
	Highlights    []string
	DataQuality   DataQuality
	GeneratedBy   GeneratedBy
	Model         *ModelInfo
}

// Sentinel domain errors for structured API error mapping and errors.Is checks.
var (
	ErrConfigInvalid      = errors.New("invalid configuration")
	ErrInvalidWindow      = errors.New("invalid analysis window")
	ErrInvalidMode        = errors.New("invalid analysis mode")
	ErrInvalidParameter   = errors.New("invalid request parameter")
	ErrRateLimited        = errors.New("concurrent analysis limit exceeded")
	ErrStorageUnavailable = errors.New("storage unavailable")
	ErrTimeout            = errors.New("operation timed out")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrThroughputBusy     = errors.New("throughput test already in progress")
	ErrThroughputDisabled = errors.New("throughput testing is disabled")
	ErrLLMUnavailable     = errors.New("llm endpoint unavailable")
	ErrLLMInvalidOutput   = errors.New("llm response failed validation")
	ErrBodyTooLarge       = errors.New("request body exceeds limit")
)
