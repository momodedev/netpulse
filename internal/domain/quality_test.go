package domain

import (
	"math"
	"testing"
	"time"
)

func TestLossRatio(t *testing.T) {
	if got := LossRatio(0, 0); got != nil {
		t.Fatalf("expected nil for zero attempts, got %v", *got)
	}
	got := LossRatio(10, 3)
	if got == nil || math.Abs(*got-0.3) > 1e-9 {
		t.Fatalf("expected 0.3, got %v", got)
	}
	got = LossRatio(5, 10)
	if got == nil || *got != 1.0 {
		t.Fatalf("expected clamped 1.0, got %v", got)
	}
}

func TestPercentile(t *testing.T) {
	if got := Percentile(nil, PercentileP95); got != nil {
		t.Fatalf("expected nil for empty slice, got %v", *got)
	}
	single := []float64{42.5}
	if got := Percentile(single, PercentileP95); got == nil || *got != 42.5 {
		t.Fatalf("expected 42.5, got %v", got)
	}
	vals := []float64{10, 20, 30, 40, 50}
	p50 := Percentile(vals, PercentileP50)
	if p50 == nil || math.Abs(*p50-30.0) > 1e-9 {
		t.Fatalf("expected p50=30, got %v", p50)
	}
	p95 := Percentile(vals, PercentileP95)
	if p95 == nil || math.Abs(*p95-48.0) > 1e-9 {
		t.Fatalf("expected p95=48, got %v", p95)
	}
}

func TestComputeJitterAndGapReset(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	interval := 5 * time.Second

	// Fewer than 2 successful samples => nil jitter.
	one := []Sample{
		{ObservedAt: base, DurationNs: int64(10 * time.Millisecond), Success: true},
		{ObservedAt: base.Add(interval), Success: false},
	}
	if got := ComputeJitterMs(one, interval); got != nil {
		t.Fatalf("expected nil jitter for single success, got %v", *got)
	}

	// Gap > 2*interval starts a new sequence, so the jump from 10ms to 100ms is skipped.
	samples := []Sample{
		{ObservedAt: base, DurationNs: int64(10 * time.Millisecond), Success: true},
		{ObservedAt: base.Add(interval), DurationNs: int64(14 * time.Millisecond), Success: true},      // diff = 4
		{ObservedAt: base.Add(4 * interval), DurationNs: int64(100 * time.Millisecond), Success: true}, // gap = 15s > 10s -> reset
		{ObservedAt: base.Add(5 * interval), DurationNs: int64(106 * time.Millisecond), Success: true}, // diff = 6
	}
	got := ComputeJitterMs(samples, interval)
	if got == nil || math.Abs(*got-5.0) > 1e-9 {
		t.Fatalf("expected jitter 5.0ms, got %v", got)
	}
}

func TestComputeRTTStats(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	interval := 5 * time.Second
	samples := []Sample{
		{ObservedAt: base, DurationNs: int64(20 * time.Millisecond), Success: true},
		{ObservedAt: base.Add(interval), DurationNs: int64(40 * time.Millisecond), Success: true},
		{ObservedAt: base.Add(2 * interval), Success: false, ErrorClass: ErrorClassTimeout},
		{ObservedAt: base.Add(3 * interval), DurationNs: int64(60 * time.Millisecond), Success: true},
	}
	stats := ComputeRTTStats("edge", samples, interval)
	if stats.Attempts != 4 || stats.Successes != 3 || stats.Failures != 1 {
		t.Fatalf("unexpected counts: %+v", stats)
	}
	if stats.LossRatio == nil || math.Abs(*stats.LossRatio-0.25) > 1e-9 {
		t.Fatalf("unexpected loss ratio: %v", stats.LossRatio)
	}
	if stats.P50Ms == nil || math.Abs(*stats.P50Ms-40.0) > 1e-9 {
		t.Fatalf("unexpected p50: %v", stats.P50Ms)
	}
	if stats.JitterMs == nil || math.Abs(*stats.JitterMs-20.0) > 1e-9 {
		t.Fatalf("unexpected jitter: %v", stats.JitterMs)
	}
}

func TestEstimateRSSIFromSignalQuality(t *testing.T) {
	cases := []struct {
		quality int
		want    int
	}{
		{-5, -100},
		{0, -100},
		{50, -75},
		{100, -50},
		{120, -50},
	}
	for _, tc := range cases {
		if got := EstimateRSSIFromSignalQuality(tc.quality); got != tc.want {
			t.Errorf("quality %d: got %d, want %d", tc.quality, got, tc.want)
		}
	}
}

func TestComputeThroughputMbps(t *testing.T) {
	// 12,500,000 bytes in 1 second = 100 Mbps.
	got := ComputeThroughputMbps(12_500_000, time.Second)
	if math.Abs(got-100.0) > 1e-9 {
		t.Fatalf("expected 100 Mbps, got %v", got)
	}
	if ComputeThroughputMbps(0, time.Second) != 0 {
		t.Fatalf("expected 0 for 0 bytes")
	}
}

func TestStableHash(t *testing.T) {
	salt1 := []byte("0123456789abcdef")
	salt2 := []byte("fedcba9876543210")
	h1 := StableHash(salt1, "CorpWiFi")
	h2 := StableHash(salt1, "CorpWiFi")
	h3 := StableHash(salt2, "CorpWiFi")
	if h1 == "" || h1 != h2 {
		t.Fatalf("expected deterministic non-empty hash")
	}
	if h1 == h3 {
		t.Fatalf("expected different salts to produce different hashes")
	}
	if StableHash(salt1, "") != "" {
		t.Fatalf("expected empty hash for empty value")
	}
}
