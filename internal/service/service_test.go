package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/api"
	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/store"
)

func TestAppEndToEndFreshDirAndGracefulShutdown(t *testing.T) {
	// Start a local TCP echo target so no Internet access is required.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp target: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	tmpDir := t.TempDir()
	cfg := config.Default()
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Server.AuthTokenPath = filepath.Join(tmpDir, "api.token")
	cfg.Storage.Path = filepath.Join(tmpDir, "netpulse.db")
	cfg.Storage.BatchFlushInterval = config.Duration(50 * time.Millisecond)
	cfg.Privacy.SaltPath = filepath.Join(tmpDir, "privacy.salt")
	cfg.Logging.Dir = filepath.Join(tmpDir, "logs")
	cfg.Probes.RTT.Interval = config.Duration(100 * time.Millisecond)
	cfg.Probes.RTT.Timeout = config.Duration(500 * time.Millisecond)
	cfg.Probes.RTT.Targets = []config.RTTTarget{
		{ID: "local-edge", Host: host, Port: port, Protocol: domain.ProtocolTCP},
	}
	cfg.Probes.DNS.Interval = config.Duration(500 * time.Millisecond)
	cfg.Probes.DNS.Names = []string{"localhost"}
	cfg.Probes.Adapter.Interval = config.Duration(500 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	app, err := NewApp(ctx, cfg, BuildInfo{Version: "test", Commit: "abc"}, false)
	if err != nil {
		t.Fatalf("NewApp failed: %v", err)
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- app.Run(ctx)
	}()

	baseURL := "http://" + app.ListenAddr()
	client := &http.Client{Timeout: 3 * time.Second}

	// Wait until /readyz returns 200.
	ready := false
	for i := 0; i < 40; i++ {
		resp, err := client.Get(baseURL + api.RouteReadyz)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("service did not become ready")
	}

	// Allow probes + batch flush to persist samples.
	time.Sleep(300 * time.Millisecond)

	// Verify /healthz, /metrics, /api/v1/summary, /api/v1/analyze.
	for _, path := range []string{api.RouteHealthz, api.RouteMetrics, api.RouteSummary + "?window=15m"} {
		resp, err := client.Get(baseURL + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", path, resp, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	resp, err := client.Post(baseURL+api.RouteAnalyze+"?window=15m&mode=rules", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST analyze failed: resp=%v err=%v", resp, err)
	}
	var rep api.ReportDTO
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatalf("decode analyze response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	client.CloseIdleConnections()
	if rep.RequestID == "" || !domain.Status(rep.Status).Valid() {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Graceful stop.
	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("App.Run returned error on graceful stop: %v", err)
		}
	case <-time.After(cfg.Server.ShutdownTimeout.Std()):
		t.Fatalf("App.Run did not shut down within timeout")
	}
}

func TestLoggerRedactsSensitiveKeys(t *testing.T) {
	var buf bytes.Buffer
	handler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if _, redact := sensitiveLogKeys[strings.ToLower(a.Key)]; redact {
				return slog.String(a.Key, redactedPlaceholder)
			}
			return a
		},
	})
	logger := slog.New(handler)
	logger.Info("redaction_test",
		"api_key", "sk-secret-123",
		"authorization", "Bearer supersecret",
		"ssid", "CorpWiFi-5G",
		"bssid", "aa:bb:cc:dd:ee:ff",
		"safe_field", "visible",
	)
	out := buf.String()
	for _, secret := range []string{"sk-secret-123", "supersecret", "CorpWiFi-5G", "aa:bb:cc:dd:ee:ff"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log output leaked secret %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "visible") || !strings.Contains(out, redactedPlaceholder) {
		t.Fatalf("unexpected log output: %s", out)
	}
}

// TestAccelerated24HourSoakRetentionAndBoundedGoroutines simulates 24 hours of
// telemetry ingestion, rollups, and bounded retention without sleeping.
func TestAccelerated24HourSoakRetentionAndBoundedGoroutines(t *testing.T) {
	startGoroutines := runtime.NumGoroutine()
	dbPath := filepath.Join(t.TempDir(), "soak.db")
	ctx := context.Background()

	st, err := store.Open(ctx, store.Options{Path: dbPath, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open soak store: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	// Simulate 24 hours in 1-minute batches (1440 minutes * 2 samples = 2880 samples).
	for hour := 0; hour < 24; hour++ {
		batch := domain.Batch{Samples: make([]domain.Sample, 0, 120)}
		for m := 0; m < 60; m++ {
			ts := base.Add(time.Duration(hour)*time.Hour + time.Duration(m)*time.Minute)
			batch.Samples = append(batch.Samples, domain.Sample{
				ObservedAt: ts,
				Kind:       domain.SampleKindRTT,
				TargetID:   "corp-edge",
				Protocol:   domain.ProtocolTCP,
				Value:      20.0 + float64(m%10),
				DurationNs: int64((20 + m%10) * int(time.Millisecond)),
				Unit:       domain.UnitMilliseconds,
				Success:    true,
			})
		}
		if err := st.Append(ctx, batch); err != nil {
			t.Fatalf("append hour %d: %v", hour, err)
		}
		hourStart := base.Add(time.Duration(hour) * time.Hour)
		if _, err := st.ComputeRollups(ctx, hourStart, hourStart.Add(time.Hour), store.Rollup15MinSeconds); err != nil {
			t.Fatalf("rollup hour %d: %v", hour, err)
		}
	}

	// Retain only the last 6 hours; verify old 18 hours are purged cleanly.
	now := base.Add(24 * time.Hour)
	deleted, err := st.RunRetention(ctx, now, 6*time.Hour, 500)
	if err != nil {
		t.Fatalf("soak retention: %v", err)
	}
	if deleted < 1000 {
		t.Fatalf("expected >1000 rows purged across samples/rollups, got %d", deleted)
	}

	snap, err := st.Snapshot(ctx, base, now)
	if err != nil {
		t.Fatalf("soak snapshot: %v", err)
	}
	if len(snap.Samples) > 400 {
		t.Fatalf("expected <=400 remaining samples (6h @ 1/min), got %d", len(snap.Samples))
	}

	endGoroutines := runtime.NumGoroutine()
	if endGoroutines > startGoroutines+10 {
		t.Fatalf("potential goroutine leak: start=%d end=%d", startGoroutines, endGoroutines)
	}
}
