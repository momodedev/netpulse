package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/analyzer"
	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/metrics"
	"github.com/netpulse/netpulse-win/internal/store"
)

type fakeReadiness struct {
	ready bool
	comps map[string]string
}

func (f fakeReadiness) CheckReady(_ context.Context) (bool, map[string]string) {
	return f.ready, f.comps
}

type fakeAnalyzer struct {
	summaryRes analyzer.SummaryResult
	summaryErr error
	analyzeRep domain.Report
	analyzeErr error
}

func (f *fakeAnalyzer) Summary(_ context.Context, _ time.Duration) (analyzer.SummaryResult, error) {
	return f.summaryRes, f.summaryErr
}

func (f *fakeAnalyzer) Analyze(_ context.Context, _ time.Duration, _ domain.AnalysisMode) (domain.Report, error) {
	return f.analyzeRep, f.analyzeErr
}

type fakeThroughputTrigger struct {
	jobID string
	err   error
}

func (f fakeThroughputTrigger) StartAsync(_ context.Context) (string, error) {
	return f.jobID, f.err
}

func TestAPIContractEndpointsAndSecurityHeaders(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Path = filepath.Join(t.TempDir(), "api.db")

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: cfg.Storage.Path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	rep := domain.Report{
		ID:          "rep-1",
		CreatedAt:   now,
		Window:      domain.Window{Start: now.Add(-time.Hour), End: now, Duration: time.Hour},
		Status:      domain.StatusDegraded,
		LikelyCause: domain.CauseWiFiInstability,
		Confidence:  0.82,
		Summary:     "Latency varied on Wi-Fi.",
		Findings:    []domain.Finding{{Code: domain.FindingRTTP95High, Value: 92, Unit: domain.UnitMilliseconds, Threshold: 80, Subject: "corp-edge"}},
		Suggestions: []string{"Use Ethernet."},
		DataQuality: domain.DataQuality{CoverageRatio: 0.98, Attempts: 720, Failures: 3, Stale: false},
		GeneratedBy: domain.GeneratedByRules,
	}
	_ = st.SaveDiagnosis(ctx, rep)

	reg := metrics.NewRegistry(metrics.Options{
		RTTBuckets: cfg.Metrics.RTTBucketsSeconds,
		DNSBuckets: cfg.Metrics.DNSBucketsSeconds,
		Build:      metrics.BuildInfo{Version: "1.0.0", Commit: "deadbeef"},
	})

	fa := &fakeAnalyzer{
		summaryRes: analyzer.SummaryResult{
			Snapshot: analyzer.DiagnosticSnapshot{
				Window: rep.Window,
				Adapter: analyzer.AdapterSummary{
					ActiveMedia: domain.MediaTypeWiFi,
					Operational: true,
					VPNState:    domain.VPNStateConnected,
				},
			},
			Report: rep,
		},
		analyzeRep: rep,
	}

	token, err := EnsureAuthToken(filepath.Join(t.TempDir(), "api.token"))
	if err != nil {
		t.Fatalf("ensure token: %v", err)
	}

	router := NewRouter(HandlerDeps{
		Config:            cfg,
		Store:             st,
		Analyzer:          fa,
		MetricsHandler:    reg.Handler(),
		Readiness:         fakeReadiness{ready: true, comps: map[string]string{"store": "ok", "scheduler": "ok"}},
		ThroughputTrigger: fakeThroughputTrigger{jobID: "job-123"},
		AuthToken:         token,
	}, nil)

	// 1. GET /healthz
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteHealthz, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz code=%d", rec.Code)
	}
	assertSecurityHeaders(t, rec)

	// 2. GET /readyz
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteReadyz, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz code=%d", rec.Code)
	}

	// 3. GET /metrics
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteMetrics, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), metrics.MetricBuildInfo) {
		t.Fatalf("metrics scrape failed: code=%d", rec.Code)
	}

	// 4. GET /api/v1/summary?window=1h
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteSummary+"?window=1h", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("summary code=%d body=%s", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec)
	var sumResp SummaryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sumResp); err != nil || sumResp.RequestID == "" || sumResp.Status != "degraded" {
		t.Fatalf("unexpected summary body: %s err=%v", rec.Body.String(), err)
	}

	// 5. Invalid window -> 400 with structured error envelope and request_id.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteSummary+"?window=99h", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid window, got %d", rec.Code)
	}
	var errEnv ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &errEnv); err != nil || errEnv.Error.Code != ErrCodeInvalidWindow || errEnv.RequestID == "" {
		t.Fatalf("unexpected error envelope: %s", rec.Body.String())
	}

	// 6. POST /api/v1/analyze?window=1h&mode=rules
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, RouteAnalyze+"?window=1h&mode=rules", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("analyze code=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"model":null`) {
		t.Fatalf("expected explicit model:null in report JSON: %s", rec.Body.String())
	}

	// 7. GET /api/v1/diagnoses?limit=20 and invalid limit > 100
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteDiagnoses+"?limit=20", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("diagnoses code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteDiagnoses+"?limit=101", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for limit=101, got %d", rec.Code)
	}

	// 8. POST /api/v1/throughput requires bearer token -> 401 without, 202 with valid token.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, RouteThroughput, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}
	authReq := httptest.NewRequest(http.MethodPost, RouteThroughput, nil)
	authReq.Header.Set(HeaderAuthorization, BearerPrefix+token)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, authReq)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with valid token, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 9. Error mappings: 429 rate limited, 503 storage unavailable, 504 timeout, 413 body too large.
	fa.analyzeErr = domain.ErrRateLimited
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, RouteAnalyze, nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	fa.analyzeErr = domain.ErrStorageUnavailable
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, RouteAnalyze, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}

	fa.analyzeErr = domain.ErrTimeout
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, RouteAnalyze, nil))
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504, got %d", rec.Code)
	}

	// Body > 1 MiB rejected with 413.
	bigReq := httptest.NewRequest(http.MethodPost, RouteAnalyze, bytes.NewReader(make([]byte, cfg.Server.MaxBodyBytes+10)))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, bigReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rec.Code)
	}
}

func TestReadyzReturns503WhenNotReady(t *testing.T) {
	cfg := config.Default()
	router := NewRouter(HandlerDeps{
		Config:    cfg,
		Readiness: fakeReadiness{ready: false, comps: map[string]string{"store": "unavailable"}},
	}, nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, RouteReadyz, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when not ready, got %d", rec.Code)
	}
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get(HeaderContentType); got != MimeJSON {
		t.Errorf("Content-Type=%q want %q", got, MimeJSON)
	}
	if got := rec.Header().Get(HeaderCacheControl); got != CacheControlNoStore {
		t.Errorf("Cache-Control=%q want %q", got, CacheControlNoStore)
	}
	if got := rec.Header().Get(HeaderContentTypeOpts); got != NoSniffValue {
		t.Errorf("X-Content-Type-Options=%q want %q", got, NoSniffValue)
	}
}

func FuzzParseWindowParam(f *testing.F) {
	f.Add("15m")
	f.Add("1h")
	f.Add("24h")
	f.Add("invalid")
	f.Add("-5s")
	h := &handlers{deps: HandlerDeps{Config: config.Default()}}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = h.parseWindowParam(raw)
	})
}
