package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"time"
)

// Mathematical and domain-invariant conversion constants.
const (
	NanosecondsPerMillisecond = float64(time.Millisecond)
	BitsPerByte               = 8.0
	BitsPerMegabit            = 1e6
	JitterGapMultiplier       = 2
	MinJitterSamples          = 2

	// Microsoft Native Wi-Fi linear RSSI mapping bounds:
	// wlanSignalQuality 0 => -100 dBm, 100 => -50 dBm.
	WLANSignalQualityMin = 0
	WLANSignalQualityMax = 100
	WLANRSSIMinDBm       = -100
	WLANRSSIMaxDBm       = -50

	PercentileP50 = 0.50
	PercentileP95 = 0.95
	PercentileP99 = 0.99
)

// RTTStats summarizes RTT, loss, and jitter statistics for a set of samples.
type RTTStats struct {
	TargetID      string
	Attempts      int
	Successes     int
	Failures      int
	LossRatio     *float64
	MinMs         *float64
	MeanMs        *float64
	P50Ms         *float64
	P95Ms         *float64
	P99Ms         *float64
	MaxMs         *float64
	JitterMs      *float64
	LatestObsTime time.Time
}

// LossRatio computes failed / attempted probes; returns nil when attempts is zero.
func LossRatio(attempts, failures int) *float64 {
	if attempts <= 0 {
		return nil
	}
	if failures < 0 {
		failures = 0
	}
	if failures > attempts {
		failures = attempts
	}
	r := float64(failures) / float64(attempts)
	return &r
}

// Percentile computes the p-th percentile (0 <= p <= 1) of a sorted slice using
// linear interpolation. Returns nil for an empty slice.
func Percentile(sorted []float64, p float64) *float64 {
	n := len(sorted)
	if n == 0 {
		return nil
	}
	if p <= 0 {
		v := sorted[0]
		return &v
	}
	if p >= 1 {
		v := sorted[n-1]
		return &v
	}
	if n == 1 {
		v := sorted[0]
		return &v
	}
	idx := p * float64(n-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		v := sorted[lo]
		return &v
	}
	frac := idx - float64(lo)
	v := sorted[lo] + frac*(sorted[hi]-sorted[lo])
	return &v
}

// DurationToMs converts an integer nanosecond duration to milliseconds.
func DurationToMs(ns int64) float64 {
	return float64(ns) / NanosecondsPerMillisecond
}

// SampleDurationMs extracts a sample's duration in milliseconds, preferring DurationNs.
func SampleDurationMs(s Sample) float64 {
	if s.DurationNs > 0 {
		return DurationToMs(s.DurationNs)
	}
	switch s.Unit {
	case UnitNanoseconds:
		return s.Value / NanosecondsPerMillisecond
	case UnitSeconds:
		return s.Value * float64(time.Second/time.Millisecond)
	default:
		return s.Value
	}
}

// ComputeJitterMs computes mean absolute difference between consecutive successful
// RTT samples in milliseconds. A gap strictly greater than 2 * expectedInterval
// starts a new jitter sequence. Returns nil if fewer than two consecutive samples exist.
func ComputeJitterMs(samples []Sample, expectedInterval time.Duration) *float64 {
	if len(samples) < MinJitterSamples {
		return nil
	}
	ordered := make([]Sample, 0, len(samples))
	for _, s := range samples {
		if s.Success {
			ordered = append(ordered, s)
		}
	}
	if len(ordered) < MinJitterSamples {
		return nil
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].ObservedAt.Before(ordered[j].ObservedAt)
	})

	maxGap := expectedInterval * JitterGapMultiplier
	var sumDiff float64
	var pairs int
	for i := 1; i < len(ordered); i++ {
		if maxGap > 0 && ordered[i].ObservedAt.Sub(ordered[i-1].ObservedAt) > maxGap {
			continue
		}
		prev := SampleDurationMs(ordered[i-1])
		curr := SampleDurationMs(ordered[i])
		sumDiff += math.Abs(curr - prev)
		pairs++
	}
	if pairs == 0 {
		return nil
	}
	j := sumDiff / float64(pairs)
	return &j
}

// ComputeRTTStats computes complete RTT, loss, and jitter statistics from samples.
func ComputeRTTStats(targetID string, samples []Sample, expectedInterval time.Duration) RTTStats {
	stats := RTTStats{
		TargetID: targetID,
		Attempts: len(samples),
	}
	if len(samples) == 0 {
		return stats
	}

	successValues := make([]float64, 0, len(samples))
	var sum float64
	for _, s := range samples {
		if s.ObservedAt.After(stats.LatestObsTime) {
			stats.LatestObsTime = s.ObservedAt
		}
		if s.Success {
			stats.Successes++
			v := SampleDurationMs(s)
			successValues = append(successValues, v)
			sum += v
		} else {
			stats.Failures++
		}
	}

	stats.LossRatio = LossRatio(stats.Attempts, stats.Failures)
	if len(successValues) == 0 {
		return stats
	}

	sort.Float64s(successValues)
	minVal := successValues[0]
	maxVal := successValues[len(successValues)-1]
	meanVal := sum / float64(len(successValues))
	stats.MinMs = &minVal
	stats.MaxMs = &maxVal
	stats.MeanMs = &meanVal
	stats.P50Ms = Percentile(successValues, PercentileP50)
	stats.P95Ms = Percentile(successValues, PercentileP95)
	stats.P99Ms = Percentile(successValues, PercentileP99)
	stats.JitterMs = ComputeJitterMs(samples, expectedInterval)
	return stats
}

// EstimateRSSIFromSignalQuality linearly interpolates Windows wlanSignalQuality (0-100)
// into an estimated RSSI in dBm (-100 to -50).
func EstimateRSSIFromSignalQuality(quality int) int {
	if quality <= WLANSignalQualityMin {
		return WLANRSSIMinDBm
	}
	if quality >= WLANSignalQualityMax {
		return WLANRSSIMaxDBm
	}
	span := WLANRSSIMaxDBm - WLANRSSIMinDBm
	return WLANRSSIMinDBm + (quality*span)/WLANSignalQualityMax
}

// ComputeThroughputMbps computes megabits per second from bytes transferred and elapsed duration.
func ComputeThroughputMbps(bytes int64, elapsed time.Duration) float64 {
	if bytes <= 0 || elapsed <= 0 {
		return 0
	}
	return (float64(bytes) * BitsPerByte) / elapsed.Seconds() / BitsPerMegabit
}

// StableHash produces a deterministic privacy-preserving HMAC-SHA256 hex digest
// using a local random salt. Returns empty string for empty input.
func StableHash(salt []byte, value string) string {
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}
