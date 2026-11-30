package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

func openTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "netpulse.db")
	st, err := Open(context.Background(), Options{
		Path:        dbPath,
		BusyTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestOpenMigrateAndWAL(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	if err := st.CheckWritable(ctx); err != nil {
		t.Fatalf("expected writable store: %v", err)
	}
	var mode string
	if err := st.reader.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", mode)
	}

	// Re-running Migrate must be idempotent.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("idempotent migrate failed: %v", err)
	}
}

func TestAppendSnapshotLatestRollupsAndRetention(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	sig := 78
	rssi := domain.EstimateRSSIFromSignalQuality(sig)

	batch := domain.Batch{
		Samples: []domain.Sample{
			{
				ObservedAt: base,
				Kind:       domain.SampleKindRTT,
				TargetID:   "corp-edge",
				Protocol:   domain.ProtocolTCP,
				Value:      22.5,
				DurationNs: int64(22500 * time.Microsecond),
				Unit:       domain.UnitMilliseconds,
				Success:    true,
			},
			{
				ObservedAt: base.Add(10 * time.Second),
				Kind:       domain.SampleKindRTT,
				TargetID:   "corp-edge",
				Protocol:   domain.ProtocolTCP,
				Value:      35.0,
				DurationNs: int64(35 * time.Millisecond),
				Unit:       domain.UnitMilliseconds,
				Success:    true,
			},
			{
				ObservedAt: base.Add(20 * time.Second),
				Kind:       domain.SampleKindRTT,
				TargetID:   "corp-edge",
				Protocol:   domain.ProtocolTCP,
				Success:    false,
				Unit:       domain.UnitMilliseconds,
				ErrorClass: domain.ErrorClassTimeout,
			},
			{
				ObservedAt: base.Add(30 * time.Second),
				Kind:       domain.SampleKindDNS,
				TargetID:   "system",
				Value:      18.0,
				DurationNs: int64(18 * time.Millisecond),
				Unit:       domain.UnitMilliseconds,
				Success:    true,
			},
		},
		Adapters: []domain.AdapterSnapshot{
			{
				ObservedAt:       base.Add(5 * time.Second),
				InterfaceHash:    "ifhash1",
				Media:            domain.MediaTypeWiFi,
				Operational:      true,
				RxBps:            866_000_000,
				TxBps:            866_000_000,
				SignalQuality:    &sig,
				EstimatedRSSIDBm: &rssi,
				VPNState:         domain.VPNStateConnected,
				NetworkHash:      "nethash1",
			},
		},
		Events: []domain.Event{
			{
				OccurredAt: base.Add(6 * time.Second),
				Type:       domain.EventVPNTransition,
				Severity:   domain.SeverityInfo,
				SubjectID:  "vpn",
				Details:    map[string]string{"to": string(domain.VPNStateConnected)},
			},
		},
	}

	if err := st.Append(ctx, batch); err != nil {
		t.Fatalf("append batch: %v", err)
	}

	snap, err := st.Snapshot(ctx, base.Add(-time.Minute), base.Add(time.Minute))
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(snap.Samples) != 4 || len(snap.Adapters) != 1 || len(snap.Events) != 1 {
		t.Fatalf("unexpected snapshot counts: samples=%d adapters=%d events=%d", len(snap.Samples), len(snap.Adapters), len(snap.Events))
	}

	latest, err := st.Latest(ctx)
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	if latest.Adapter == nil || latest.Adapter.VPNState != domain.VPNStateConnected {
		t.Fatalf("unexpected latest adapter: %+v", latest.Adapter)
	}
	if latest.LatestDNS == nil || len(latest.LatestRTTByTarget) != 1 {
		t.Fatalf("unexpected latest samples: %+v", latest)
	}

	// Rollups computation.
	nRollups, err := st.ComputeRollups(ctx, base.Add(-time.Minute), base.Add(time.Minute), Rollup1MinSeconds)
	if err != nil || nRollups != 2 {
		t.Fatalf("expected 2 rollups, got %d err=%v", nRollups, err)
	}

	// Save and retrieve diagnosis.
	rep := domain.Report{
		ID:          "diag-1",
		CreatedAt:   base.Add(40 * time.Second),
		Window:      domain.Window{Start: base, End: base.Add(time.Minute), Duration: time.Minute},
		Status:      domain.StatusHealthy,
		LikelyCause: domain.CauseHealthy,
		Confidence:  0.95,
		Summary:     "Network is healthy.",
		GeneratedBy: domain.GeneratedByRules,
	}
	if err := st.SaveDiagnosis(ctx, rep); err != nil {
		t.Fatalf("save diagnosis: %v", err)
	}
	diags, err := st.ListDiagnoses(ctx, 10)
	if err != nil || len(diags) != 1 || diags[0].ID != "diag-1" {
		t.Fatalf("unexpected diagnoses: %+v err=%v", diags, err)
	}

	// Retention should delete records older than cutoff in bounded chunks.
	deleted, err := st.RunRetention(ctx, base.Add(48*time.Hour), 24*time.Hour, 2)
	if err != nil {
		t.Fatalf("run retention: %v", err)
	}
	if deleted < 6 {
		t.Fatalf("expected at least 6 deleted rows across tables, got %d", deleted)
	}
	snapAfter, err := st.Snapshot(ctx, base.Add(-time.Minute), base.Add(time.Minute))
	if err != nil {
		t.Fatalf("snapshot after retention: %v", err)
	}
	if len(snapAfter.Samples) != 0 || len(snapAfter.Adapters) != 0 || len(snapAfter.Events) != 0 {
		t.Fatalf("expected empty snapshot after retention")
	}
}

func TestConcurrentReadsDuringWrites(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	base := time.Now().UTC()

	var wg sync.WaitGroup
	errCh := make(chan error, 40)

	// Writer goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			b := domain.Batch{
				Samples: []domain.Sample{{
					ObservedAt: base.Add(time.Duration(i) * time.Second),
					Kind:       domain.SampleKindRTT,
					TargetID:   "edge",
					Protocol:   domain.ProtocolTCP,
					Value:      float64(10 + i),
					DurationNs: int64((10 + i) * int(time.Millisecond)),
					Unit:       domain.UnitMilliseconds,
					Success:    true,
				}},
			}
			if err := st.Append(ctx, b); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Concurrent readers.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				if _, err := st.Snapshot(ctx, base.Add(-time.Minute), base.Add(time.Hour)); err != nil {
					errCh <- err
					return
				}
				if _, err := st.Latest(ctx); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent read/write error: %v", err)
	}
}

func TestMalformedJSONRowsHandledGracefully(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := formatTime(time.Now().UTC())

	_, err := st.writer.ExecContext(ctx,
		`INSERT INTO samples (observed_at, kind, target_id, value_real, unit, success, error_class, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		now, "rtt", "edge", 12.0, "ms", 1, "", "{not-valid-json",
	)
	if err != nil {
		t.Fatalf("seed malformed sample: %v", err)
	}
	_, err = st.writer.ExecContext(ctx,
		`INSERT INTO diagnoses (id, created_at, window_start, window_end, mode, status, likely_cause, confidence, summary, report_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"bad-1", now, now, now, "rules", "degraded", "dns_path", 0.7, "fallback summary", "{corrupt",
	)
	if err != nil {
		t.Fatalf("seed malformed diagnosis: %v", err)
	}

	snap, err := st.Snapshot(ctx, time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(time.Hour))
	if err != nil || len(snap.Samples) != 1 {
		t.Fatalf("expected graceful sample read, got len=%d err=%v", len(snap.Samples), err)
	}
	diags, err := st.ListDiagnoses(ctx, 5)
	if err != nil || len(diags) != 1 || diags[0].Summary != "fallback summary" {
		t.Fatalf("expected graceful diagnosis recovery, got %+v err=%v", diags, err)
	}
}
