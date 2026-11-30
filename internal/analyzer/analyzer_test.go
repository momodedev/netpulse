package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/store"
)

type scenarioFixture struct {
	Name             string   `json:"name"`
	WindowSeconds    int      `json:"window_seconds"`
	ExpectedStatus   string   `json:"expected_status"`
	ExpectedCause    string   `json:"expected_cause"`
	ExpectedFindings []string `json:"expected_findings"`
	RTTTargets       []struct {
		ID              string    `json:"id"`
		Protocol        string    `json:"protocol"`
		Corporate       bool      `json:"corporate"`
		IntervalSeconds int       `json:"interval_seconds"`
		Count           int       `json:"count"`
		RTTMsPattern    []float64 `json:"rtt_ms_pattern"`
		FailureEvery    int       `json:"failure_every"`
	} `json:"rtt_targets"`
	DNS struct {
		ResolverID       string    `json:"resolver_id"`
		IntervalSeconds  int       `json:"interval_seconds"`
		Count            int       `json:"count"`
		LatencyMsPattern []float64 `json:"latency_ms_pattern"`
		FailureEvery     int       `json:"failure_every"`
	} `json:"dns"`
	Adapters []struct {
		OffsetSeconds int    `json:"offset_seconds"`
		Media         string `json:"media"`
		Operational   bool   `json:"operational"`
		RxBps         uint64 `json:"rx_bps"`
		TxBps         uint64 `json:"tx_bps"`
		SignalQuality *int   `json:"signal_quality"`
		VPNState      string `json:"vpn_state"`
	} `json:"adapters"`
	Events []struct {
		OffsetSeconds int    `json:"offset_seconds"`
		Type          string `json:"type"`
		Severity      string `json:"severity"`
		SubjectID     string `json:"subject_id"`
	} `json:"events"`
}

func loadFixtureBatch(t *testing.T, fixturePath string, end time.Time) (scenarioFixture, domain.Batch, config.Config) {
	t.Helper()
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture %s: %v", fixturePath, err)
	}
	var fx scenarioFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", fixturePath, err)
	}

	start := end.Add(-time.Duration(fx.WindowSeconds) * time.Second)
	cfg := config.Default()
	cfg.Storage.Path = filepath.Join(t.TempDir(), fx.Name+".db")
	cfg.Probes.RTT.Targets = nil

	var batch domain.Batch
	for _, tgt := range fx.RTTTargets {
		cfg.Probes.RTT.Targets = append(cfg.Probes.RTT.Targets, config.RTTTarget{
			ID:        tgt.ID,
			Host:      "127.0.0.1",
			Port:      443,
			Protocol:  domain.Protocol(tgt.Protocol),
			Corporate: tgt.Corporate,
		})
		for i := 0; i < tgt.Count; i++ {
			ts := start.Add(time.Duration(i*tgt.IntervalSeconds) * time.Second)
			failed := tgt.FailureEvery > 0 && (i+1)%tgt.FailureEvery == 0
			sm := domain.Sample{
				ObservedAt: ts,
				Kind:       domain.SampleKindRTT,
				TargetID:   tgt.ID,
				Protocol:   domain.Protocol(tgt.Protocol),
				Unit:       domain.UnitMilliseconds,
				Success:    !failed,
			}
			if failed {
				sm.ErrorClass = domain.ErrorClassTimeout
			} else {
				ms := tgt.RTTMsPattern[i%len(tgt.RTTMsPattern)]
				sm.Value = ms
				sm.DurationNs = int64(ms * domain.NanosecondsPerMillisecond)
			}
			batch.Samples = append(batch.Samples, sm)
		}
	}

	for i := 0; i < fx.DNS.Count; i++ {
		ts := start.Add(time.Duration(i*fx.DNS.IntervalSeconds) * time.Second)
		failed := fx.DNS.FailureEvery > 0 && (i+1)%fx.DNS.FailureEvery == 0
		sm := domain.Sample{
			ObservedAt: ts,
			Kind:       domain.SampleKindDNS,
			TargetID:   fx.DNS.ResolverID,
			Unit:       domain.UnitMilliseconds,
			Success:    !failed,
		}
		if failed {
			sm.ErrorClass = domain.ErrorClassTimeout
		} else {
			ms := fx.DNS.LatencyMsPattern[i%len(fx.DNS.LatencyMsPattern)]
			sm.Value = ms
			sm.DurationNs = int64(ms * domain.NanosecondsPerMillisecond)
		}
		batch.Samples = append(batch.Samples, sm)
	}

	for _, ad := range fx.Adapters {
		snap := domain.AdapterSnapshot{
			ObservedAt:    start.Add(time.Duration(ad.OffsetSeconds) * time.Second),
			InterfaceHash: "ifhash",
			Media:         domain.MediaType(ad.Media),
			Operational:   ad.Operational,
			RxBps:         ad.RxBps,
			TxBps:         ad.TxBps,
			SignalQuality: ad.SignalQuality,
			VPNState:      domain.VPNState(ad.VPNState),
		}
		batch.Adapters = append(batch.Adapters, snap)
	}

	for _, ev := range fx.Events {
		batch.Events = append(batch.Events, domain.Event{
			OccurredAt: start.Add(time.Duration(ev.OffsetSeconds) * time.Second),
			Type:       domain.EventType(ev.Type),
			Severity:   domain.Severity(ev.Severity),
			SubjectID:  ev.SubjectID,
		})
	}
	return fx, batch, cfg
}

func TestGoldenFixtureScenarios(t *testing.T) {
	scenarios := []string{"healthy", "degraded_wifi", "dns_vpn", "loss_burst"}
	end := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	for _, name := range scenarios {
		t.Run(name, func(t *testing.T) {
			fxPath := filepath.Join("..", "..", "testdata", name, "fixture.json")
			fx, batch, cfg := loadFixtureBatch(t, fxPath, end)

			ctx := context.Background()
			st, err := store.Open(ctx, store.Options{Path: cfg.Storage.Path, BusyTimeout: 5 * time.Second})
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer st.Close()
			if err := st.Append(ctx, batch); err != nil {
				t.Fatalf("append fixture batch: %v", err)
			}

			svc := NewService(cfg, st, nil, nil).WithClock(func() time.Time { return end })
			rep, err := svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeRules)
			if err != nil {
				t.Fatalf("analyze: %v", err)
			}

			if string(rep.Status) != fx.ExpectedStatus {
				t.Fatalf("status got %q, want %q (findings=%+v)", rep.Status, fx.ExpectedStatus, rep.Findings)
			}
			if string(rep.LikelyCause) != fx.ExpectedCause {
				t.Fatalf("cause got %q, want %q", rep.LikelyCause, fx.ExpectedCause)
			}
			if rep.GeneratedBy != domain.GeneratedByRules {
				t.Fatalf("expected rules generator, got %q", rep.GeneratedBy)
			}

			gotCodes := make(map[string]bool, len(rep.Findings))
			for _, f := range rep.Findings {
				gotCodes[string(f.Code)] = true
			}
			for _, wantCode := range fx.ExpectedFindings {
				if !gotCodes[wantCode] {
					t.Errorf("missing expected finding %q in %+v", wantCode, rep.Findings)
				}
			}

			// Verify diagnosis was persisted in SQLite.
			saved, err := st.ListDiagnoses(ctx, 5)
			if err != nil || len(saved) != 1 || saved[0].ID != rep.ID {
				t.Fatalf("expected persisted diagnosis, got %+v err=%v", saved, err)
			}
		})
	}
}

func TestUnknownStatusWhenInsufficientCoverage(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Path = filepath.Join(t.TempDir(), "empty.db")
	cfg.Probes.RTT.Targets = []config.RTTTarget{{ID: "edge", Host: "127.0.0.1", Port: 443, Protocol: domain.ProtocolTCP}}

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: cfg.Storage.Path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := NewService(cfg, st, nil, nil).WithClock(func() time.Time { return now })
	rep, err := svc.Analyze(ctx, 15*time.Minute, domain.AnalysisModeRules)
	if err != nil {
		t.Fatalf("analyze empty: %v", err)
	}
	if rep.Status != domain.StatusUnknown || rep.LikelyCause != domain.CauseInsufficientData {
		t.Fatalf("expected unknown/insufficient_data, got %s/%s", rep.Status, rep.LikelyCause)
	}
}

func TestHybridModeSuccessCachingRateLimitAndFallback(t *testing.T) {
	end := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fxPath := filepath.Join("..", "..", "testdata", "degraded_wifi", "fixture.json")
	fx, batch, cfg := loadFixtureBatch(t, fxPath, end)

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: cfg.Storage.Path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if err := st.Append(ctx, batch); err != nil {
		t.Fatalf("append: %v", err)
	}

	var (
		llmCalls  int
		mu        sync.Mutex
		returnBad bool
		blockCh   chan struct{}
		startedCh chan struct{}
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		llmCalls++
		bad := returnBad
		bCh := blockCh
		sCh := startedCh
		mu.Unlock()

		if sCh != nil {
			select {
			case sCh <- struct{}{}:
			default:
			}
		}
		if bCh != nil {
			<-bCh
		}

		w.Header().Set("Content-Type", "application/json")
		if bad {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"ok\",\"highlights\":[],\"suggestion_ids\":[\"unknown_id\"]}"}}]}`))
			return
		}
		resp := map[string]any{
			"model":    "test-model-v1",
			"provider": "corp-ai",
			"choices": []map[string]any{{
				"message": map[string]any{
					"content": `{"summary":"Wi-Fi signal weakened during the window, causing latency spikes.","highlights":["Weak Wi-Fi signal"],"suggestion_ids":["use_ethernet","move_closer_ap"]}`,
				},
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg.Analysis.LLM.Endpoint = srv.URL
	cfg.Analysis.LLM.Model = "test-model-v1"
	cfg.Analysis.LLM.AuthMode = config.LLMAuthModeAPIKey
	cfg.Analysis.LLM.ResolvedAPIKey = "secret-key-must-never-leak"
	cfg.Analysis.HybridCacheTTL = config.Duration(2 * time.Second)

	llmClient, err := NewHTTPLLMClient(cfg.Analysis.LLM, cfg.Analysis.MaxLLMSummaryChars, cfg.Analysis.MaxLLMResponseBytes)
	if err != nil {
		t.Fatalf("new llm client: %v", err)
	}
	llmClient.WithHTTPClient(srv.Client())

	now := end
	svc := NewService(cfg, st, llmClient, nil).WithClock(func() time.Time { return now })

	// 1. First hybrid call succeeds and uses rules+llm.
	rep1, err := svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	if err != nil {
		t.Fatalf("hybrid 1: %v", err)
	}
	if rep1.GeneratedBy != domain.GeneratedByRulesPlusLLM || rep1.Status != domain.StatusDegraded || rep1.LikelyCause != domain.CauseWiFiInstability {
		t.Fatalf("unexpected hybrid report: %+v", rep1)
	}
	if rep1.Model == nil || rep1.Model.Model != "test-model-v1" {
		t.Fatalf("expected model metadata, got %+v", rep1.Model)
	}

	// 2. Identical call within TTL returns cached report without invoking LLM again.
	_, err = svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	if err != nil {
		t.Fatalf("hybrid cached: %v", err)
	}
	mu.Lock()
	if llmCalls != 1 {
		t.Fatalf("expected 1 LLM call due to hybrid cache, got %d", llmCalls)
	}
	mu.Unlock()

	// 3. After cache expires, concurrent second call must be rejected with ErrRateLimited (429).
	now = end.Add(3 * time.Second)
	mu.Lock()
	blockCh = make(chan struct{})
	startedCh = make(chan struct{}, 1)
	mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	}()
	<-startedCh
	_, rateErr := svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	close(blockCh)
	wg.Wait()
	if !errors.Is(rateErr, domain.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited for concurrent hybrid call, got %v", rateErr)
	}

	// 4. Schema failure falls back cleanly to rules_fallback without error.
	now = end.Add(6 * time.Second)
	mu.Lock()
	blockCh = nil
	startedCh = nil
	returnBad = true
	mu.Unlock()
	repFallback, err := svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	if err != nil {
		t.Fatalf("expected fallback report without error, got %v", err)
	}
	if repFallback.GeneratedBy != domain.GeneratedByRulesFallback {
		t.Fatalf("expected rules_fallback, got %q", repFallback.GeneratedBy)
	}
}

func TestCompactSnapshotExcludesSensitiveFields(t *testing.T) {
	snap := DiagnosticSnapshot{
		Window: domain.Window{Duration: time.Hour},
		Adapter: AdapterSummary{
			ActiveMedia: domain.MediaTypeWiFi,
			VPNState:    domain.VPNStateConnected,
		},
	}
	rep := domain.Report{
		Status:        domain.StatusDegraded,
		LikelyCause:   domain.CauseWiFiInstability,
		Confidence:    0.82,
		SuggestionIDs: []string{SugIDUseEthernet},
	}
	compact := BuildCompactLLMSnapshot(snap, rep)
	raw, err := MarshalCompactPrompt(compact)
	if err != nil {
		t.Fatalf("marshal compact: %v", err)
	}
	for _, forbidden := range []string{"ssid", "bssid", "interface_hash", "network_hash", "resolved_ip"} {
		if strings.Contains(strings.ToLower(raw), forbidden) {
			t.Fatalf("compact snapshot must not contain %q: %s", forbidden, raw)
		}
	}
}

type fakeTokenProvider struct {
	token string
	err   error
}

func (f fakeTokenProvider) GetBearerToken(_ context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.token, nil
}

func TestHybridModeEntraIDAndResponsesAPI(t *testing.T) {
	end := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fxPath := filepath.Join("..", "..", "testdata", "degraded_wifi", "fixture.json")
	fx, batch, cfg := loadFixtureBatch(t, fxPath, end)

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: cfg.Storage.Path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if err := st.Append(ctx, batch); err != nil {
		t.Fatalf("append: %v", err)
	}

	var gotAuthHeader string
	var gotBody map[string]any

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthHeader = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"id":    "resp_123",
			"model": "gpt-6.1-sol",
			"output": []map[string]any{{
				"type": "message",
				"role": "assistant",
				"content": []map[string]any{{
					"type": "output_text",
					"text": `{"summary":"Wi-Fi signal degraded during the window.","highlights":["Signal dropped below threshold"],"suggestion_ids":["use_ethernet","move_closer_ap"]}`,
				}},
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg.Analysis.LLM.Endpoint = srv.URL + "/openai/v1/responses"
	cfg.Analysis.LLM.Model = "gpt-6.1-sol"
	cfg.Analysis.LLM.AuthMode = config.LLMAuthModeEntraID
	cfg.Analysis.LLM.EntraScope = config.DefaultEntraAIScope
	cfg.Analysis.LLM.APIStyle = config.LLMAPIStyleAuto

	llmClient, err := NewHTTPLLMClient(cfg.Analysis.LLM, cfg.Analysis.MaxLLMSummaryChars, cfg.Analysis.MaxLLMResponseBytes)
	if err != nil {
		t.Fatalf("new entra llm client: %v", err)
	}
	llmClient.WithHTTPClient(srv.Client()).WithTokenProvider(fakeTokenProvider{token: "entra-test-bearer-token"})

	svc := NewService(cfg, st, llmClient, nil).WithClock(func() time.Time { return end })
	rep, err := svc.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	if err != nil {
		t.Fatalf("entra hybrid analyze: %v", err)
	}
	if rep.GeneratedBy != domain.GeneratedByRulesPlusLLM {
		t.Fatalf("expected rules+llm, got %q", rep.GeneratedBy)
	}
	if gotAuthHeader != "Bearer entra-test-bearer-token" {
		t.Fatalf("expected Entra ID bearer header, got %q", gotAuthHeader)
	}
	if gotBody["model"] != "gpt-6.1-sol" || gotBody["instructions"] == nil || gotBody["input"] == nil {
		t.Fatalf("expected Responses API payload fields (model/instructions/input), got %+v", gotBody)
	}
	if rep.Model == nil || rep.Model.Model != "gpt-6.1-sol" {
		t.Fatalf("expected model gpt-6.1-sol in report, got %+v", rep.Model)
	}

	// Token acquisition failure must fall back cleanly to rules_fallback.
	llmClient.WithTokenProvider(fakeTokenProvider{err: domain.ErrLLMUnavailable})
	svcFail := NewService(cfg, st, llmClient, nil).WithClock(func() time.Time { return end })
	repFallback, err := svcFail.Analyze(ctx, time.Duration(fx.WindowSeconds)*time.Second, domain.AnalysisModeHybrid)
	if err != nil {
		t.Fatalf("expected fallback without error, got %v", err)
	}
	if repFallback.GeneratedBy != domain.GeneratedByRulesFallback {
		t.Fatalf("expected rules_fallback on entra auth failure, got %q", repFallback.GeneratedBy)
	}
}

func FuzzParseAndValidateLLMOutput(f *testing.F) {
	f.Add([]byte(`{"summary":"ok","highlights":["a"],"suggestion_ids":["use_ethernet"]}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(`{"summary":"ok","extra":1,"suggestion_ids":["use_ethernet"]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseAndValidateLLMOutput(data, []string{SugIDUseEthernet}, 200)
	})
}
