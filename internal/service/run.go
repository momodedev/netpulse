package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/netpulse/netpulse-win/internal/aggregator"
	"github.com/netpulse/netpulse-win/internal/analyzer"
	"github.com/netpulse/netpulse-win/internal/api"
	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/metrics"
	"github.com/netpulse/netpulse-win/internal/probe"
	windowsprobe "github.com/netpulse/netpulse-win/internal/probe/windows"
	"github.com/netpulse/netpulse-win/internal/store"
)

const (
	saltByteLength       = 32
	saltFilePerm         = 0o600
	dirPerm              = 0o750
	redactedPlaceholder  = "[REDACTED]"
	defaultSchedulerSeed = 20260101
	readHeaderTimeout    = 5 * time.Second
	rollupInterval       = 1 * time.Minute
	rollup15MinInterval  = 15 * time.Minute
	serviceNameDefault   = "NetPulse"
	serviceDisplayName   = "NetPulse Network Quality Service"
	serviceDescription   = "Continuous local network quality monitoring, Prometheus metrics, and diagnostics."
)

// BuildInfo carries build-time version metadata injected via -ldflags.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// App wires and owns the complete lifecycle of NetPulse with zero package globals.
type App struct {
	cfg        config.Config
	build      BuildInfo
	logger     *slog.Logger
	logCloser  io.Closer
	store      *store.SQLiteStore
	metrics    *metrics.Registry
	aggregator *aggregator.Aggregator
	scheduler  *probe.Scheduler
	analyzer   *analyzer.Service
	throughput *probe.ThroughputProbe
	httpServer *http.Server
	listener   net.Listener
	authToken  string

	readyMu    sync.RWMutex
	migrated   bool
	shuttingDn atomic.Bool
}

// NewApp initializes storage, metrics, probes, aggregator, analyzer, and HTTP server.
func NewApp(ctx context.Context, cfg config.Config, build BuildInfo, consoleOutput bool) (*App, error) {
	logger, logCloser, err := NewLogger(cfg.Logging, consoleOutput)
	if err != nil {
		return nil, fmt.Errorf("init logger: %w", err)
	}

	digest, err := cfg.DigestSHA256()
	if err != nil {
		_ = logCloser.Close()
		return nil, fmt.Errorf("config digest: %w", err)
	}
	logger.Info("starting netpulse",
		"version", build.Version,
		"commit", build.Commit,
		"config_sha256", digest,
		"listen", cfg.Server.Listen,
		"mode", string(cfg.Analysis.Mode),
		"storage_path", cfg.Storage.Path,
	)

	salt, err := ensureSalt(cfg.Privacy.SaltPath)
	if err != nil {
		_ = logCloser.Close()
		return nil, fmt.Errorf("ensure privacy salt: %w", err)
	}

	authToken, err := api.EnsureAuthToken(cfg.Server.AuthTokenPath)
	if err != nil {
		_ = logCloser.Close()
		return nil, fmt.Errorf("ensure api auth token: %w", err)
	}

	st, err := store.Open(ctx, store.Options{
		Path:        cfg.Storage.Path,
		BusyTimeout: cfg.Storage.BusyTimeout.Std(),
	})
	if err != nil {
		_ = logCloser.Close()
		return nil, err
	}

	reg := metrics.NewRegistry(metrics.Options{
		RTTBuckets: cfg.Metrics.RTTBucketsSeconds,
		DNSBuckets: cfg.Metrics.DNSBucketsSeconds,
		Build: metrics.BuildInfo{
			Version: build.Version,
			Commit:  build.Commit,
		},
	})

	agg := aggregator.New(cfg, st, reg, logger)

	clock := probe.RealClock{}
	rttProbe := probe.NewRTTProbe(cfg.Probes.RTT, clock, windowsprobe.NewICMPEchoer())
	dnsProbe := probe.NewDNSProbe(cfg.Probes.DNS, clock)
	adapterProbe := probe.NewAdapterProbe(
		windowsprobe.NewAdapterReader(),
		windowsprobe.NewWiFiReader(),
		cfg.Privacy,
		salt,
		clock,
	)
	tpProbe, err := probe.NewThroughputProbe(cfg.Probes.Throughput, clock, agg.IsMetered)
	if err != nil {
		_ = st.Close()
		_ = logCloser.Close()
		return nil, err
	}

	jobs := []probe.Job{
		{
			Probe:       rttProbe,
			Interval:    cfg.Probes.RTT.Interval.Std(),
			Timeout:     cfg.Probes.RTT.Timeout.Std() * time.Duration(len(cfg.Probes.RTT.Targets)+1),
			JitterRatio: 0.05,
			RunOnStart:  true,
		},
		{
			Probe:       dnsProbe,
			Interval:    cfg.Probes.DNS.Interval.Std(),
			Timeout:     cfg.Probes.DNS.Timeout.Std(),
			JitterRatio: 0.05,
			RunOnStart:  true,
		},
		{
			Probe:       adapterProbe,
			Interval:    cfg.Probes.Adapter.Interval.Std(),
			Timeout:     cfg.Probes.Adapter.Interval.Std(),
			JitterRatio: 0.05,
			RunOnStart:  true,
		},
	}
	if cfg.Probes.Throughput.Enabled {
		jobs = append(jobs, probe.Job{
			Probe:       tpProbe,
			Interval:    cfg.Probes.Throughput.Interval.Std(),
			Timeout:     cfg.Probes.Throughput.Timeout.Std(),
			JitterRatio: cfg.Probes.Throughput.StartJitterRatio,
			RunOnStart:  true,
		})
	}

	sched := probe.NewScheduler(
		clock,
		defaultSchedulerSeed,
		agg.Submit,
		func(probeName string, perr error) {
			logger.Warn("probe run error", "probe", probeName, "error", perr.Error())
		},
		jobs...,
	)

	var llmClient analyzer.LLMClient
	if cfg.Analysis.LLM.Endpoint != "" {
		c, cerr := analyzer.NewHTTPLLMClient(
			cfg.Analysis.LLM,
			cfg.Analysis.MaxLLMSummaryChars,
			cfg.Analysis.MaxLLMResponseBytes,
		)
		if cerr != nil {
			_ = st.Close()
			_ = logCloser.Close()
			return nil, cerr
		}
		llmClient = c
	}
	anSvc := analyzer.NewService(cfg, st, llmClient, logger)

	app := &App{
		cfg:        cfg,
		build:      build,
		logger:     logger,
		logCloser:  logCloser,
		store:      st,
		metrics:    reg,
		aggregator: agg,
		scheduler:  sched,
		analyzer:   anSvc,
		throughput: tpProbe,
		authToken:  authToken,
		migrated:   true,
	}

	router := api.NewRouter(api.HandlerDeps{
		Config:            cfg,
		Store:             st,
		Analyzer:          anSvc,
		MetricsHandler:    reg.Handler(),
		Readiness:         app,
		ThroughputTrigger: app,
		AuthToken:         authToken,
	}, logger)

	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		_ = st.Close()
		_ = logCloser.Close()
		return nil, fmt.Errorf("listen %s: %w", cfg.Server.Listen, err)
	}
	app.listener = ln
	app.httpServer = &http.Server{
		Handler:           router,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       cfg.Server.RequestTimeout.Std(),
		WriteTimeout:      cfg.Server.RequestTimeout.Std() + time.Second,
	}

	return app, nil
}

// ListenAddr returns the bound TCP address (useful when port 0 is used in dev/tests).
func (a *App) ListenAddr() string {
	if a.listener == nil {
		return a.cfg.Server.Listen
	}
	return a.listener.Addr().String()
}

// AuthToken returns the active bearer token for local mutation endpoints.
func (a *App) AuthToken() string {
	return a.authToken
}

// CheckReady implements api.ReadinessChecker.
func (a *App) CheckReady(ctx context.Context) (bool, map[string]string) {
	components := map[string]string{
		"migrations": "ok",
		"store":      "ok",
		"scheduler":  "ok",
	}
	ready := true

	if a.shuttingDn.Load() {
		components["service"] = "shutting_down"
		return false, components
	}
	a.readyMu.RLock()
	mig := a.migrated
	a.readyMu.RUnlock()
	if !mig {
		components["migrations"] = "pending"
		ready = false
	}
	if err := a.store.CheckWritable(ctx); err != nil {
		components["store"] = "unavailable"
		ready = false
	}
	if !a.scheduler.Started() {
		components["scheduler"] = "not_started"
		ready = false
	}
	return ready, components
}

// StartAsync implements api.ThroughputTrigger for POST /api/v1/throughput.
func (a *App) StartAsync(_ context.Context) (string, error) {
	if !a.cfg.Probes.Throughput.Enabled {
		return "", domain.ErrThroughputDisabled
	}
	jobID := uuid.NewString()
	go func() {
		runCtx, cancel := context.WithTimeout(context.Background(), a.cfg.Probes.Throughput.Timeout.Std())
		defer cancel()
		obs, err := a.throughput.TriggerOnce(runCtx)
		if err != nil {
			a.logger.Warn("on-demand throughput run skipped or failed", "job_id", jobID, "error", err.Error())
			return
		}
		for _, o := range obs {
			a.aggregator.Submit(o)
		}
		a.aggregator.Submit(domain.Observation{
			Kind:      domain.ObservationEvent,
			ProbeName: probe.NameThroughput,
			Priority:  true,
			Event: &domain.Event{
				OccurredAt: time.Now().UTC(),
				Type:       domain.EventThroughputComplete,
				Severity:   domain.SeverityInfo,
				SubjectID:  jobID,
			},
		})
	}()
	return jobID, nil
}

// Run starts all workers and the HTTP server, blocks until ctx is canceled, and
// executes the normative graceful shutdown sequence.
func (a *App) Run(ctx context.Context) error {
	workerCtx, cancelWorkers := context.WithCancel(context.Background())

	a.aggregator.Start(workerCtx)
	a.scheduler.Start(workerCtx)

	var maintWG sync.WaitGroup
	maintWG.Add(1)
	go func() {
		defer maintWG.Done()
		a.runMaintenance(workerCtx)
	}()

	srvErrCh := make(chan error, 1)
	go func() {
		a.logger.Info("http server listening", "addr", a.ListenAddr())
		err := a.httpServer.Serve(a.listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
		}
		close(srvErrCh)
	}()

	var runErr error
	select {
	case <-ctx.Done():
		a.logger.Info("shutdown signal received")
	case err := <-srvErrCh:
		if err != nil {
			runErr = err
			a.logger.Error("http server error", "error", err.Error())
		}
	}

	// Normative shutdown sequence:
	// 1. Stop accepting API work.
	a.shuttingDn.Store(true)
	shutdownTimeout := a.cfg.Server.ShutdownTimeout.Std()
	if shutdownTimeout <= 0 {
		shutdownTimeout = config.DefaultShutdownTimeout
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()

	if err := a.httpServer.Shutdown(shutdownCtx); err != nil {
		a.logger.Warn("http server shutdown warning", "error", err.Error())
	}

	// 2. Cancel schedulers and maintenance loops.
	cancelWorkers()

	// 3. Wait up to shutdownTimeout for workers.
	if err := a.scheduler.Wait(shutdownCtx); err != nil {
		a.logger.Warn("scheduler wait timed out", "error", err.Error())
	}
	maintDone := make(chan struct{})
	go func() {
		maintWG.Wait()
		close(maintDone)
	}()
	select {
	case <-maintDone:
	case <-shutdownCtx.Done():
	}

	// 4. Drain and flush storage queue.
	if err := a.aggregator.CloseAndDrain(shutdownCtx); err != nil {
		a.logger.Warn("aggregator drain timed out", "error", err.Error())
	}

	// 5. Checkpoint and close SQLite.
	if err := a.store.Close(); err != nil {
		a.logger.Warn("store close warning", "error", err.Error())
	}

	a.logger.Info("netpulse stopped cleanly")
	if a.logCloser != nil {
		_ = a.logCloser.Close()
	}
	return runErr
}

func (a *App) runMaintenance(ctx context.Context) {
	cleanupTicker := time.NewTicker(a.cfg.Storage.CleanupInterval.Std())
	defer cleanupTicker.Stop()

	rollup1mTicker := time.NewTicker(rollupInterval)
	defer rollup1mTicker.Stop()

	rollup15mTicker := time.NewTicker(rollup15MinInterval)
	defer rollup15mTicker.Stop()

	var (
		autoInitTimer *time.Timer
		autoInitCh    <-chan time.Time
		autoTicker    *time.Ticker
		autoTickCh    <-chan time.Time
	)
	if autoInt := a.cfg.Analysis.AutoInterval.Std(); autoInt > 0 {
		autoInitTimer = time.NewTimer(config.DefaultAutoAnalysisStartupWait)
		autoInitCh = autoInitTimer.C
		defer autoInitTimer.Stop()

		autoTicker = time.NewTicker(autoInt)
		autoTickCh = autoTicker.C
		defer autoTicker.Stop()
	}

	runAutoAnalysis := func() {
		win := a.cfg.Analysis.DefaultWindow.Std()
		mode := a.cfg.Analysis.Mode
		anCtx, cancel := context.WithTimeout(ctx, a.cfg.Server.RequestTimeout.Std())
		defer cancel()
		rep, err := a.analyzer.Analyze(anCtx, win, mode)
		if err != nil {
			if ctx.Err() == nil {
				a.logger.Warn("periodic analysis failed", "error", err.Error())
			}
			return
		}
		a.aggregator.Submit(domain.Observation{
			Kind:      domain.ObservationEvent,
			ProbeName: "analyzer",
			Priority:  true,
			Event: &domain.Event{
				OccurredAt: rep.CreatedAt,
				Type:       domain.EventDiagnosisCreated,
				Severity:   diagnosisSeverity(rep.Status),
				SubjectID:  string(rep.LikelyCause),
				Details: map[string]string{
					"status":       string(rep.Status),
					"generated_by": string(rep.GeneratedBy),
					"diagnosis_id": rep.ID,
				},
			},
		})
		a.logger.Info("periodic analysis completed",
			"diagnosis_id", rep.ID,
			"status", string(rep.Status),
			"likely_cause", string(rep.LikelyCause),
			"generated_by", string(rep.GeneratedBy),
		)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-autoInitCh:
			autoInitCh = nil
			runAutoAnalysis()
		case <-autoTickCh:
			runAutoAnalysis()
		case now := <-rollup1mTicker.C:
			utc := now.UTC()
			if _, err := a.store.ComputeRollups(ctx, utc.Add(-2*time.Minute), utc, store.Rollup1MinSeconds); err != nil && ctx.Err() == nil {
				a.logger.Warn("1m rollup failed", "error", err.Error())
			}
		case now := <-rollup15mTicker.C:
			utc := now.UTC()
			if _, err := a.store.ComputeRollups(ctx, utc.Add(-30*time.Minute), utc, store.Rollup15MinSeconds); err != nil && ctx.Err() == nil {
				a.logger.Warn("15m rollup failed", "error", err.Error())
			}
		case now := <-cleanupTicker.C:
			deleted, err := a.store.RunRetention(ctx, now.UTC(), a.cfg.Storage.Retention.Std(), a.cfg.Storage.RetentionChunkSize)
			if err != nil && ctx.Err() == nil {
				a.logger.Warn("retention cleanup failed", "error", err.Error())
			} else if deleted > 0 {
				a.logger.Info("retention cleanup completed", "deleted_rows", deleted)
			}
		}
	}
}

func diagnosisSeverity(s domain.Status) domain.Severity {
	switch s {
	case domain.StatusUnstable:
		return domain.SeverityCritical
	case domain.StatusDegraded:
		return domain.SeverityWarning
	default:
		return domain.SeverityInfo
	}
}

func ensureSalt(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	if raw, err := os.ReadFile(clean); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if decoded, derr := hex.DecodeString(trimmed); derr == nil && len(decoded) >= saltByteLength {
			return decoded, nil
		}
	}
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return nil, err
		}
	}
	salt := make([]byte, saltByteLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if err := os.WriteFile(clean, []byte(hex.EncodeToString(salt)+"\n"), saltFilePerm); err != nil {
		return nil, err
	}
	return salt, nil
}

// sensitiveLogKeys defines keys that are always redacted from structured logs.
var sensitiveLogKeys = map[string]struct{}{
	"api_key":       {},
	"apikey":        {},
	"authorization": {},
	"token":         {},
	"bearer":        {},
	"secret":        {},
	"password":      {},
	"ssid":          {},
	"bssid":         {},
	"raw_prompt":    {},
	"raw_response":  {},
}

// NewLogger creates a structured JSON slog.Logger with redaction and file rotation.
func NewLogger(cfg config.LoggingConfig, consoleOutput bool) (*slog.Logger, io.Closer, error) {
	var writers []io.Writer
	var closer io.Closer = io.NopCloser(nil)

	if consoleOutput {
		writers = append(writers, os.Stderr)
	}
	if strings.TrimSpace(cfg.Dir) != "" {
		rot, err := newRotatingFileWriter(
			filepath.Join(cfg.Dir, config.DefaultLogFilename),
			cfg.MaxFileBytes,
			cfg.MaxBackups,
		)
		if err != nil {
			return nil, nil, err
		}
		writers = append(writers, rot)
		closer = rot
	}
	if len(writers) == 0 {
		writers = append(writers, os.Stderr)
	}

	var out io.Writer
	if len(writers) == 1 {
		out = writers[0]
	} else {
		out = io.MultiWriter(writers...)
	}

	level := parseLogLevel(cfg.Level)
	handler := slog.NewJSONHandler(out, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if _, redact := sensitiveLogKeys[strings.ToLower(a.Key)]; redact {
				return slog.String(a.Key, redactedPlaceholder)
			}
			return a
		},
	})
	return slog.New(handler), closer, nil
}

func parseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// rotatingFileWriter provides simple size-based JSON log file rotation.
type rotatingFileWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
}

func newRotatingFileWriter(path string, maxBytes int64, maxBackups int) (*rotatingFileWriter, error) {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), dirPerm); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_APPEND|os.O_WRONLY, saltFilePerm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	var sz int64
	if err == nil {
		sz = info.Size()
	}
	return &rotatingFileWriter{
		path:       clean,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
		file:       f,
		size:       sz,
	}, nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.maxBytes > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	if w.maxBackups > 0 {
		for i := w.maxBackups - 1; i >= 1; i-- {
			src := fmt.Sprintf("%s.%d", w.path, i)
			dst := fmt.Sprintf("%s.%d", w.path, i+1)
			_ = os.Rename(src, dst)
		}
		_ = os.Rename(w.path, fmt.Sprintf("%s.1", w.path))
	} else {
		_ = os.Remove(w.path)
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, saltFilePerm)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		return err
	}
	return nil
}
