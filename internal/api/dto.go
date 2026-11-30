package api

import (
	"net/http"
	"time"

	"github.com/netpulse/netpulse-win/internal/analyzer"
	"github.com/netpulse/netpulse-win/internal/domain"
)

// Route and query parameter constants shared across router, handlers, and tests.
const (
	RouteHealthz    = "/healthz"
	RouteReadyz     = "/readyz"
	RouteMetrics    = "/metrics"
	RouteSummary    = "/api/v1/summary"
	RouteAnalyze    = "/api/v1/analyze"
	RouteDiagnoses  = "/api/v1/diagnoses"
	RouteEvents     = "/api/v1/events"
	RouteThroughput = "/api/v1/throughput"

	QueryWindow = "window"
	QueryMode   = "mode"
	QueryLimit  = "limit"

	HeaderContentType     = "Content-Type"
	HeaderCacheControl    = "Cache-Control"
	HeaderContentTypeOpts = "X-Content-Type-Options"
	HeaderAuthorization   = "Authorization"
	HeaderRequestID       = "X-Request-Id"

	MimeJSON            = "application/json"
	CacheControlNoStore = "no-store"
	NoSniffValue        = "nosniff"
	BearerPrefix        = "Bearer "
)

// HealthResponse is returned by GET /healthz.
type HealthResponse struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
}

// ReadyResponse is returned by GET /readyz.
type ReadyResponse struct {
	RequestID  string            `json:"request_id"`
	Status     string            `json:"status"`
	Components map[string]string `json:"components"`
}

// WindowDTO represents an RFC 3339 time window.
type WindowDTO struct {
	Start    string `json:"start"`
	End      string `json:"end"`
	Duration string `json:"duration"`
}

// FindingDTO represents a single quantitative finding in API responses.
type FindingDTO struct {
	Code       string  `json:"code"`
	Value      float64 `json:"value"`
	Unit       string  `json:"unit"`
	Threshold  float64 `json:"threshold"`
	Subject    string  `json:"subject"`
	ObservedAt string  `json:"observed_at,omitempty"`
}

// DataQualityDTO represents sample coverage and staleness metadata.
type DataQualityDTO struct {
	CoverageRatio float64 `json:"coverage_ratio"`
	Attempts      int     `json:"attempts"`
	Failures      int     `json:"failures"`
	Stale         bool    `json:"stale"`
}

// ModelInfoDTO represents optional LLM metadata (null when unused).
type ModelInfoDTO struct {
	Provider       string `json:"provider,omitempty"`
	Model          string `json:"model,omitempty"`
	FallbackReason string `json:"fallback_reason,omitempty"`
}

// ReportDTO is the API response contract for POST /api/v1/analyze and diagnosis history.
type ReportDTO struct {
	RequestID   string         `json:"request_id,omitempty"`
	ID          string         `json:"id,omitempty"`
	CreatedAt   string         `json:"created_at,omitempty"`
	Window      WindowDTO      `json:"window"`
	Status      string         `json:"status"`
	LikelyCause string         `json:"likely_cause"`
	Confidence  float64        `json:"confidence"`
	Summary     string         `json:"summary"`
	Findings    []FindingDTO   `json:"findings"`
	Suggestions []string       `json:"suggestions"`
	Highlights  []string       `json:"highlights,omitempty"`
	DataQuality DataQualityDTO `json:"data_quality"`
	GeneratedBy string         `json:"generated_by"`
	Model       *ModelInfoDTO  `json:"model"`
}

// TargetMetricsDTO summarizes per-target RTT/jitter/loss metrics in GET /api/v1/summary.
type TargetMetricsDTO struct {
	TargetID  string   `json:"target_id"`
	Attempts  int      `json:"attempts"`
	Failures  int      `json:"failures"`
	LossRatio *float64 `json:"loss_ratio"`
	P50Ms     *float64 `json:"p50_ms"`
	P95Ms     *float64 `json:"p95_ms"`
	P99Ms     *float64 `json:"p99_ms"`
	JitterMs  *float64 `json:"jitter_ms"`
}

// DNSMetricsDTO summarizes DNS performance in GET /api/v1/summary.
type DNSMetricsDTO struct {
	Attempts     int      `json:"attempts"`
	Failures     int      `json:"failures"`
	FailureRatio *float64 `json:"failure_ratio"`
	P50Ms        *float64 `json:"p50_ms"`
	P95Ms        *float64 `json:"p95_ms"`
}

// AdapterMetricsDTO summarizes active interface, Wi-Fi, and VPN telemetry in GET /api/v1/summary.
type AdapterMetricsDTO struct {
	Media               string `json:"media"`
	Operational         bool   `json:"operational"`
	VPNState            string `json:"vpn_state"`
	RxBps               uint64 `json:"rx_bps"`
	TxBps               uint64 `json:"tx_bps"`
	SignalQualityLatest *int   `json:"signal_quality_latest"`
	SignalQualityMin    *int   `json:"signal_quality_min"`
}

// SummaryResponse is the deterministic response for GET /api/v1/summary.
type SummaryResponse struct {
	RequestID    string             `json:"request_id"`
	Window       WindowDTO          `json:"window"`
	Status       string             `json:"status"`
	LikelyCause  string             `json:"likely_cause"`
	Confidence   float64            `json:"confidence"`
	Summary      string             `json:"summary"`
	Findings     []FindingDTO       `json:"findings"`
	Suggestions  []string           `json:"suggestions"`
	DataQuality  DataQualityDTO     `json:"data_quality"`
	Targets      []TargetMetricsDTO `json:"targets"`
	DNS          DNSMetricsDTO      `json:"dns"`
	Adapter      AdapterMetricsDTO  `json:"adapter"`
	DownloadMbps *float64           `json:"download_mbps"`
	UploadMbps   *float64           `json:"upload_mbps"`
	GeneratedBy  string             `json:"generated_by"`
}

// DiagnosesResponse wraps bounded diagnosis history for GET /api/v1/diagnoses.
type DiagnosesResponse struct {
	RequestID string      `json:"request_id"`
	Diagnoses []ReportDTO `json:"diagnoses"`
}

// EventDTO represents a state-change or anomaly event for Grafana annotations / timeline.
type EventDTO struct {
	ID         int64             `json:"id"`
	OccurredAt string            `json:"occurred_at"`
	Type       string            `json:"type"`
	Severity   string            `json:"severity"`
	SubjectID  string            `json:"subject_id"`
	Details    map[string]string `json:"details,omitempty"`
}

// EventsResponse wraps bounded timeline events for GET /api/v1/events.
type EventsResponse struct {
	RequestID string     `json:"request_id"`
	Window    WindowDTO  `json:"window"`
	Events    []EventDTO `json:"events"`
}

// ThroughputAcceptedResponse is returned with 202 Accepted by POST /api/v1/throughput.
type ThroughputAcceptedResponse struct {
	RequestID string `json:"request_id"`
	JobID     string `json:"job_id"`
	Status    string `json:"status"`
}

func formatWindowDuration(d time.Duration) string {
	switch d {
	case 15 * time.Minute:
		return "15m"
	case time.Hour:
		return "1h"
	case 24 * time.Hour:
		return "24h"
	default:
		return d.String()
	}
}

func toWindowDTO(w domain.Window) WindowDTO {
	return WindowDTO{
		Start:    w.Start.UTC().Format(time.RFC3339),
		End:      w.End.UTC().Format(time.RFC3339),
		Duration: formatWindowDuration(w.Duration),
	}
}

func toFindingsDTO(findings []domain.Finding) []FindingDTO {
	out := make([]FindingDTO, 0, len(findings))
	for _, f := range findings {
		dto := FindingDTO{
			Code:      string(f.Code),
			Value:     f.Value,
			Unit:      string(f.Unit),
			Threshold: f.Threshold,
			Subject:   f.Subject,
		}
		if !f.ObservedAt.IsZero() {
			dto.ObservedAt = f.ObservedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, dto)
	}
	return out
}

func toReportDTO(reqID string, rep domain.Report) ReportDTO {
	var modelDTO *ModelInfoDTO
	if rep.Model != nil {
		modelDTO = &ModelInfoDTO{
			Provider:       rep.Model.Provider,
			Model:          rep.Model.Model,
			FallbackReason: rep.Model.FallbackReason,
		}
	}
	suggestions := rep.Suggestions
	if suggestions == nil {
		suggestions = []string{}
	}
	dto := ReportDTO{
		RequestID:   reqID,
		ID:          rep.ID,
		Window:      toWindowDTO(rep.Window),
		Status:      string(rep.Status),
		LikelyCause: string(rep.LikelyCause),
		Confidence:  rep.Confidence,
		Summary:     rep.Summary,
		Findings:    toFindingsDTO(rep.Findings),
		Suggestions: suggestions,
		Highlights:  rep.Highlights,
		DataQuality: DataQualityDTO{
			CoverageRatio: rep.DataQuality.CoverageRatio,
			Attempts:      rep.DataQuality.Attempts,
			Failures:      rep.DataQuality.Failures,
			Stale:         rep.DataQuality.Stale,
		},
		GeneratedBy: string(rep.GeneratedBy),
		Model:       modelDTO,
	}
	if !rep.CreatedAt.IsZero() {
		dto.CreatedAt = rep.CreatedAt.UTC().Format(time.RFC3339)
	}
	return dto
}

func toSummaryResponse(reqID string, res analyzer.SummaryResult) SummaryResponse {
	targets := make([]TargetMetricsDTO, 0, len(res.Snapshot.RTTByTarget))
	for _, st := range res.Snapshot.RTTByTarget {
		targets = append(targets, TargetMetricsDTO{
			TargetID:  st.TargetID,
			Attempts:  st.Attempts,
			Failures:  st.Failures,
			LossRatio: st.LossRatio,
			P50Ms:     st.P50Ms,
			P95Ms:     st.P95Ms,
			P99Ms:     st.P99Ms,
			JitterMs:  st.JitterMs,
		})
	}
	suggestions := res.Report.Suggestions
	if suggestions == nil {
		suggestions = []string{}
	}
	return SummaryResponse{
		RequestID:   reqID,
		Window:      toWindowDTO(res.Report.Window),
		Status:      string(res.Report.Status),
		LikelyCause: string(res.Report.LikelyCause),
		Confidence:  res.Report.Confidence,
		Summary:     res.Report.Summary,
		Findings:    toFindingsDTO(res.Report.Findings),
		Suggestions: suggestions,
		DataQuality: DataQualityDTO{
			CoverageRatio: res.Report.DataQuality.CoverageRatio,
			Attempts:      res.Report.DataQuality.Attempts,
			Failures:      res.Report.DataQuality.Failures,
			Stale:         res.Report.DataQuality.Stale,
		},
		Targets: targets,
		DNS: DNSMetricsDTO{
			Attempts:     res.Snapshot.DNS.Attempts,
			Failures:     res.Snapshot.DNS.Failures,
			FailureRatio: res.Snapshot.DNS.FailureRatio,
			P50Ms:        res.Snapshot.DNS.P50Ms,
			P95Ms:        res.Snapshot.DNS.P95Ms,
		},
		Adapter: AdapterMetricsDTO{
			Media:               string(res.Snapshot.Adapter.ActiveMedia),
			Operational:         res.Snapshot.Adapter.Operational,
			VPNState:            string(res.Snapshot.Adapter.VPNState),
			RxBps:               res.Snapshot.Adapter.LatestRxBps,
			TxBps:               res.Snapshot.Adapter.LatestTxBps,
			SignalQualityLatest: res.Snapshot.Adapter.SignalQualityLatest,
			SignalQualityMin:    res.Snapshot.Adapter.SignalQualityMin,
		},
		DownloadMbps: res.Snapshot.DownloadMbps,
		UploadMbps:   res.Snapshot.UploadMbps,
		GeneratedBy:  string(res.Report.GeneratedBy),
	}
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set(HeaderContentType, MimeJSON)
	w.Header().Set(HeaderCacheControl, CacheControlNoStore)
	w.Header().Set(HeaderContentTypeOpts, NoSniffValue)
}
