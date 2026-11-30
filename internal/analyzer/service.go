package analyzer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/store"
)

// Analyzer defines the core diagnostic interface.
type Analyzer interface {
	Analyze(ctx context.Context, window time.Duration, mode domain.AnalysisMode) (domain.Report, error)
	Summary(ctx context.Context, window time.Duration) (SummaryResult, error)
}

// SummaryResult pairs the deterministic diagnostic snapshot with its rules-only assessment.
type SummaryResult struct {
	Snapshot DiagnosticSnapshot
	Report   domain.Report
}

type hybridCacheEntry struct {
	fingerprint string
	expiresAt   time.Time
	report      domain.Report
}

// Service orchestrates deterministic analysis, optional hybrid LLM summarization,
// caching, single-concurrency rate limiting, and diagnosis persistence.
type Service struct {
	cfg     config.Config
	store   store.Store
	llm     LLMClient
	nowFunc func() time.Time
	logger  *slog.Logger

	allowedWindows map[time.Duration]struct{}
	hybridSem      chan struct{}

	cacheMu     sync.Mutex
	hybridCache map[time.Duration]hybridCacheEntry
}

// NewService constructs an Analyzer service. llm may be nil for rules-only mode.
func NewService(cfg config.Config, st store.Store, llm LLMClient, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	allowed := make(map[time.Duration]struct{}, len(cfg.Analysis.AllowedWindows))
	for _, w := range cfg.Analysis.AllowedWindows {
		allowed[w.Std()] = struct{}{}
	}
	return &Service{
		cfg:            cfg,
		store:          st,
		llm:            llm,
		nowFunc:        func() time.Time { return time.Now().UTC() },
		logger:         logger,
		allowedWindows: allowed,
		hybridSem:      make(chan struct{}, 1),
		hybridCache:    make(map[time.Duration]hybridCacheEntry),
	}
}

// WithClock overrides the clock used by Service (for deterministic tests).
func (s *Service) WithClock(nowFn func() time.Time) *Service {
	if nowFn != nil {
		s.nowFunc = nowFn
	}
	return s
}

// IsWindowAllowed reports whether window is configured in analysis.allowed_windows.
func (s *Service) IsWindowAllowed(window time.Duration) bool {
	_, ok := s.allowedWindows[window]
	return ok
}

// Summary returns a deterministic snapshot and rules-only report without invoking any LLM.
func (s *Service) Summary(ctx context.Context, window time.Duration) (SummaryResult, error) {
	if window == 0 {
		window = s.cfg.Analysis.DefaultWindow.Std()
	}
	if !s.IsWindowAllowed(window) {
		return SummaryResult{}, fmt.Errorf("%w: window %s not in allowed_windows", domain.ErrInvalidWindow, window)
	}
	now := s.nowFunc()
	raw, err := s.store.Snapshot(ctx, now.Add(-window), now)
	if err != nil {
		return SummaryResult{}, err
	}
	diagSnap := BuildDiagnosticSnapshot(raw, s.cfg, now)
	rep := EvaluateRules(diagSnap, s.cfg, now)
	return SummaryResult{Snapshot: diagSnap, Report: rep}, nil
}

// Analyze generates a diagnostic report for window and mode, persists it, and returns it.
// Hybrid mode enforces concurrency=1 (429 ErrRateLimited), caches identical requests for
// hybrid_cache_ttl, and falls back to rules_fallback on any LLM error.
func (s *Service) Analyze(ctx context.Context, window time.Duration, mode domain.AnalysisMode) (domain.Report, error) {
	if window == 0 {
		window = s.cfg.Analysis.DefaultWindow.Std()
	}
	if !s.IsWindowAllowed(window) {
		return domain.Report{}, fmt.Errorf("%w: window %s not allowed", domain.ErrInvalidWindow, window)
	}
	if mode == "" {
		mode = s.cfg.Analysis.Mode
	}
	if !mode.Valid() {
		return domain.Report{}, fmt.Errorf("%w: unsupported mode %q", domain.ErrInvalidMode, mode)
	}

	now := s.nowFunc()
	raw, err := s.store.Snapshot(ctx, now.Add(-window), now)
	if err != nil {
		return domain.Report{}, err
	}
	diagSnap := BuildDiagnosticSnapshot(raw, s.cfg, now)
	report := EvaluateRules(diagSnap, s.cfg, now)

	if mode == domain.AnalysisModeHybrid {
		fp := diagSnap.Fingerprint()
		if cached, ok := s.getCachedHybrid(window, fp, now); ok {
			return cached, nil
		}

		select {
		case s.hybridSem <- struct{}{}:
			defer func() { <-s.hybridSem }()
		default:
			return domain.Report{}, domain.ErrRateLimited
		}

		// Re-check cache after acquiring semaphore.
		if cached, ok := s.getCachedHybrid(window, fp, now); ok {
			return cached, nil
		}

		report = s.augmentWithLLM(ctx, diagSnap, report)
		s.putCachedHybrid(window, fp, now, report)
	}

	if err := s.store.SaveDiagnosis(ctx, report); err != nil {
		return domain.Report{}, err
	}
	return report, nil
}

func (s *Service) augmentWithLLM(ctx context.Context, snap DiagnosticSnapshot, deterministic domain.Report) domain.Report {
	if s.llm == nil {
		deterministic.GeneratedBy = domain.GeneratedByRulesFallback
		deterministic.Model = &domain.ModelInfo{FallbackReason: "llm_not_configured"}
		return deterministic
	}

	compact := BuildCompactLLMSnapshot(snap, deterministic)
	res, err := s.llm.Summarize(ctx, compact)
	if err != nil {
		reason := sanitizeLLMErrorClass(err)
		s.logger.Warn("llm augmentation failed; returning deterministic rules fallback", "error_class", reason)
		deterministic.GeneratedBy = domain.GeneratedByRulesFallback
		deterministic.Model = &domain.ModelInfo{FallbackReason: reason}
		return deterministic
	}

	// Preserve deterministic Status, LikelyCause, Confidence, Findings, DataQuality verbatim.
	deterministic.Summary = res.Output.Summary
	deterministic.Highlights = res.Output.Highlights
	if len(res.Output.SuggestionIDs) > 0 {
		deterministic.SuggestionIDs = res.Output.SuggestionIDs
		deterministic.Suggestions = resolveSuggestions(res.Output.SuggestionIDs)
	}
	deterministic.GeneratedBy = domain.GeneratedByRulesPlusLLM
	if res.Model != "" || res.Provider != "" {
		deterministic.Model = &domain.ModelInfo{
			Provider: res.Provider,
			Model:    res.Model,
		}
	}
	return deterministic
}

func (s *Service) getCachedHybrid(window time.Duration, fp string, now time.Time) (domain.Report, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	entry, ok := s.hybridCache[window]
	if !ok || entry.fingerprint != fp || now.After(entry.expiresAt) {
		return domain.Report{}, false
	}
	return entry.report, true
}

func (s *Service) putCachedHybrid(window time.Duration, fp string, now time.Time, report domain.Report) {
	ttl := s.cfg.Analysis.HybridCacheTTL.Std()
	if ttl <= 0 {
		ttl = config.DefaultHybridCacheTTL
	}
	s.cacheMu.Lock()
	s.hybridCache[window] = hybridCacheEntry{
		fingerprint: fp,
		expiresAt:   now.Add(ttl),
		report:      report,
	}
	s.cacheMu.Unlock()
}

func sanitizeLLMErrorClass(err error) string {
	switch {
	case errors.Is(err, domain.ErrLLMInvalidOutput):
		return "schema_validation_failed"
	case errors.Is(err, domain.ErrLLMUnavailable):
		return "provider_unavailable"
	case errors.Is(err, context.DeadlineExceeded):
		return "provider_timeout"
	default:
		return "provider_error"
	}
}
