package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/netpulse/netpulse-win/internal/analyzer"
	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/store"
)

// ReadinessChecker evaluates whether store migrations, writability, and schedulers are ready.
type ReadinessChecker interface {
	CheckReady(ctx context.Context) (bool, map[string]string)
}

// ThroughputTrigger starts a controlled on-demand throughput run asynchronously.
type ThroughputTrigger interface {
	StartAsync(ctx context.Context) (string, error)
}

// HandlerDeps injects all dependencies required by the HTTP API handlers.
type HandlerDeps struct {
	Config            config.Config
	Store             store.Store
	Analyzer          analyzer.Analyzer
	MetricsHandler    http.Handler
	Readiness         ReadinessChecker
	ThroughputTrigger ThroughputTrigger
	AuthToken         string
}

type handlers struct {
	deps HandlerDeps
}

func (h *handlers) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{
		RequestID: middleware.GetReqID(r.Context()),
		Status:    "ok",
	})
}

func (h *handlers) readyz(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.GetReqID(r.Context())
	if h.deps.Readiness == nil {
		writeJSON(w, http.StatusServiceUnavailable, ReadyResponse{
			RequestID:  reqID,
			Status:     "not_ready",
			Components: map[string]string{"readiness": "unconfigured"},
		})
		return
	}
	ready, components := h.deps.Readiness.CheckReady(r.Context())
	status := http.StatusOK
	label := "ready"
	if !ready {
		status = http.StatusServiceUnavailable
		label = "not_ready"
	}
	writeJSON(w, status, ReadyResponse{
		RequestID:  reqID,
		Status:     label,
		Components: components,
	})
}

func (h *handlers) summary(w http.ResponseWriter, r *http.Request) {
	win, err := h.parseWindowParam(r.URL.Query().Get(QueryWindow))
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	res, err := h.deps.Analyzer.Summary(r.Context(), win)
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	reqID := middleware.GetReqID(r.Context())
	writeJSON(w, http.StatusOK, toSummaryResponse(reqID, res))
}

func (h *handlers) analyze(w http.ResponseWriter, r *http.Request) {
	win, err := h.parseWindowParam(r.URL.Query().Get(QueryWindow))
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	modeRaw := strings.TrimSpace(r.URL.Query().Get(QueryMode))
	mode := h.deps.Config.Analysis.Mode
	if modeRaw != "" {
		mode = domain.AnalysisMode(modeRaw)
		if !mode.Valid() {
			mapDomainError(w, r, domain.ErrInvalidMode)
			return
		}
	}

	report, err := h.deps.Analyzer.Analyze(r.Context(), win, mode)
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	reqID := middleware.GetReqID(r.Context())
	writeJSON(w, http.StatusOK, toReportDTO(reqID, report))
}

func (h *handlers) diagnoses(w http.ResponseWriter, r *http.Request) {
	limit := config.DefaultDiagnosesPageSize
	maxLimit := h.deps.Config.Analysis.MaxDiagnosesLimit
	if maxLimit <= 0 {
		maxLimit = config.DefaultMaxDiagnosesLimit
	}
	if raw := strings.TrimSpace(r.URL.Query().Get(QueryLimit)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > maxLimit {
			mapDomainError(w, r, domain.ErrInvalidParameter)
			return
		}
		limit = parsed
	}
	reports, err := h.deps.Store.ListDiagnoses(r.Context(), limit)
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	dtos := make([]ReportDTO, 0, len(reports))
	for _, rep := range reports {
		dtos = append(dtos, toReportDTO("", rep))
	}
	writeJSON(w, http.StatusOK, DiagnosesResponse{
		RequestID: middleware.GetReqID(r.Context()),
		Diagnoses: dtos,
	})
}

func (h *handlers) events(w http.ResponseWriter, r *http.Request) {
	win, err := h.parseWindowParam(r.URL.Query().Get(QueryWindow))
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	limit := config.DefaultMaxDiagnosesLimit
	if raw := strings.TrimSpace(r.URL.Query().Get(QueryLimit)); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > config.DefaultMaxDiagnosesLimit {
			mapDomainError(w, r, domain.ErrInvalidParameter)
			return
		}
		limit = parsed
	}

	now := time.Now().UTC()
	from := now.Add(-win)
	evs, err := h.deps.Store.ListEvents(r.Context(), from, now, limit)
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	dtos := make([]EventDTO, 0, len(evs))
	for _, ev := range evs {
		dtos = append(dtos, EventDTO{
			ID:         ev.ID,
			OccurredAt: ev.OccurredAt.UTC().Format(time.RFC3339),
			Type:       string(ev.Type),
			Severity:   string(ev.Severity),
			SubjectID:  ev.SubjectID,
			Details:    ev.Details,
		})
	}
	writeJSON(w, http.StatusOK, EventsResponse{
		RequestID: middleware.GetReqID(r.Context()),
		Window:    toWindowDTO(domain.Window{Start: from, End: now, Duration: win}),
		Events:    dtos,
	})
}

func (h *handlers) triggerThroughput(w http.ResponseWriter, r *http.Request) {
	if h.deps.ThroughputTrigger == nil {
		mapDomainError(w, r, domain.ErrThroughputDisabled)
		return
	}
	jobID, err := h.deps.ThroughputTrigger.StartAsync(r.Context())
	if err != nil {
		mapDomainError(w, r, err)
		return
	}
	if jobID == "" {
		jobID = uuid.NewString()
	}
	writeJSON(w, http.StatusAccepted, ThroughputAcceptedResponse{
		RequestID: middleware.GetReqID(r.Context()),
		JobID:     jobID,
		Status:    "accepted",
	})
}

func (h *handlers) parseWindowParam(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return h.deps.Config.Analysis.DefaultWindow.Std(), nil
	}
	d, err := config.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, domain.ErrInvalidWindow
	}
	for _, allowed := range h.deps.Config.Analysis.AllowedWindows {
		if allowed.Std() == d {
			return d, nil
		}
	}
	return 0, domain.ErrInvalidWindow
}
