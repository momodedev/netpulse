package aggregator

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/metrics"
	"github.com/netpulse/netpulse-win/internal/store"
)

func TestAggregatorBackpressureAndTransitions(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Path = filepath.Join(t.TempDir(), "agg.db")
	cfg.Storage.ChannelCapacity = 2
	cfg.Storage.BatchSize = 10
	cfg.Storage.BatchFlushInterval = config.Duration(20 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, store.Options{Path: cfg.Storage.Path, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := metrics.NewRegistry(metrics.Options{
		RTTBuckets: cfg.Metrics.RTTBucketsSeconds,
		DNSBuckets: cfg.Metrics.DNSBucketsSeconds,
	})
	agg := New(cfg, st, reg, nil)

	now := time.Now().UTC()
	// Submit 4 samples into capacity=2 BEFORE starting consumer: oldest 2 must drop, high-priority event must survive.
	for i := 0; i < 4; i++ {
		agg.Submit(domain.Observation{
			Kind:      domain.ObservationSample,
			ProbeName: "rtt",
			Sample: &domain.Sample{
				ObservedAt: now.Add(time.Duration(i) * time.Second),
				Kind:       domain.SampleKindRTT,
				TargetID:   "edge",
				Protocol:   domain.ProtocolTCP,
				DurationNs: int64((10 + i) * int(time.Millisecond)),
				Value:      float64(10 + i),
				Unit:       domain.UnitMilliseconds,
				Success:    true,
			},
		})
	}
	agg.Submit(domain.Observation{
		Kind:      domain.ObservationEvent,
		ProbeName: "rtt",
		Priority:  true,
		Event: &domain.Event{
			OccurredAt: now,
			Type:       domain.EventICMPUnavailable,
			Severity:   domain.SeverityInfo,
			SubjectID:  "icmp1",
		},
	})

	agg.Start(ctx)

	// Submit two adapter snapshots with VPN transition and link-rate drop.
	sig1, sig2 := 80, 40
	agg.Submit(domain.Observation{
		Kind:      domain.ObservationAdapter,
		ProbeName: "adapter",
		Adapter: &domain.AdapterSnapshot{
			ObservedAt:     now.Add(5 * time.Second),
			InterfaceHash:  "if1",
			InterfaceLabel: "wifi0",
			Media:          domain.MediaTypeWiFi,
			Operational:    true,
			RxBps:          866_000_000,
			TxBps:          866_000_000,
			SignalQuality:  &sig1,
			VPNState:       domain.VPNStateDisconnected,
			NetworkHash:    "net1",
		},
	})
	agg.Submit(domain.Observation{
		Kind:      domain.ObservationAdapter,
		ProbeName: "adapter",
		Adapter: &domain.AdapterSnapshot{
			ObservedAt:     now.Add(15 * time.Second),
			InterfaceHash:  "if1",
			InterfaceLabel: "wifi0",
			Media:          domain.MediaTypeWiFi,
			Operational:    true,
			RxBps:          200_000_000,
			TxBps:          200_000_000,
			SignalQuality:  &sig2,
			VPNState:       domain.VPNStateConnected,
			NetworkHash:    "net2",
		},
	})

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer waitCancel()
	if err := agg.CloseAndDrain(waitCtx); err != nil {
		t.Fatalf("close and drain: %v", err)
	}

	snap, err := st.Snapshot(context.Background(), now.Add(-time.Minute), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(snap.Samples) != 2 {
		t.Fatalf("expected 2 retained samples (2 dropped from cap=2), got %d", len(snap.Samples))
	}
	// Verify oldest dropped: remaining should be values 12 and 13.
	if snap.Samples[0].Value != 12 || snap.Samples[1].Value != 13 {
		t.Fatalf("expected newest samples (12, 13), got (%v, %v)", snap.Samples[0].Value, snap.Samples[1].Value)
	}
	// High-priority ICMP event + VPN transition + Wi-Fi roaming + link rate change = 4 events.
	if len(snap.Events) != 4 {
		t.Fatalf("expected 4 events, got %d: %+v", len(snap.Events), snap.Events)
	}
}
