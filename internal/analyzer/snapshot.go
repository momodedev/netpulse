package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

// DNSStats summarizes DNS probe measurements over an analysis window.
type DNSStats struct {
	Attempts     int
	Successes    int
	Failures     int
	FailureRatio *float64
	MeanMs       *float64
	P50Ms        *float64
	P95Ms        *float64
	P99Ms        *float64
	LatestObs    time.Time
}

// AdapterSummary captures aggregated adapter, Wi-Fi, and VPN indicators for a window.
type AdapterSummary struct {
	SampleCount         int
	ActiveMedia         domain.MediaType
	Operational         bool
	VPNState            domain.VPNState
	LatestRxBps         uint64
	LatestTxBps         uint64
	SignalQualityLatest *int
	SignalQualityMin    *int
	SignalQualityMax    *int
	SignalQualityDrop   int
	WiFiRoamingCount    int
	VPNTransitions      int
	AdapterChanges      int
	NetworkChanges      int
	LatestVPNTransition time.Time
}

// AnomalyInterval marks a contiguous burst of failed or degraded probes.
type AnomalyInterval struct {
	Start   time.Time
	End     time.Time
	Subject string
	Kind    domain.SampleKind
	Count   int
}

// DiagnosticSnapshot is the immutable normalized input to the deterministic rule engine.
type DiagnosticSnapshot struct {
	Window           domain.Window
	DataQuality      domain.DataQuality
	RTTByTarget      map[string]domain.RTTStats
	CorporateTargets map[string]bool
	DNS              DNSStats
	DownloadMbps     *float64
	UploadMbps       *float64
	Adapter          AdapterSummary
	Events           []domain.Event
	AnomalyIntervals []AnomalyInterval
	UsedRollups      bool
	LatestSampleTime time.Time
}

// BuildDiagnosticSnapshot transforms raw/rolled-up store data into an immutable DiagnosticSnapshot.
func BuildDiagnosticSnapshot(raw domain.Snapshot, cfg config.Config, now time.Time) DiagnosticSnapshot {
	nowUTC := now.UTC()
	win := domain.Window{
		Start:    raw.From.UTC(),
		End:      raw.To.UTC(),
		Duration: raw.To.Sub(raw.From),
	}

	corpTargets := make(map[string]bool, len(cfg.Probes.RTT.Targets))
	requiredTargets := 0
	for _, t := range cfg.Probes.RTT.Targets {
		if t.Corporate {
			corpTargets[t.ID] = true
		}
		if !t.Optional {
			requiredTargets++
		}
	}
	if requiredTargets == 0 {
		requiredTargets = 1
	}

	rttSamplesByTarget := make(map[string][]domain.Sample)
	var dnsSamples []domain.Sample
	var latestDL, latestUL *domain.Sample
	var latestSample time.Time

	for _, sm := range raw.Samples {
		if sm.ObservedAt.After(latestSample) {
			latestSample = sm.ObservedAt
		}
		switch sm.Kind {
		case domain.SampleKindRTT:
			rttSamplesByTarget[sm.TargetID] = append(rttSamplesByTarget[sm.TargetID], sm)
			if sm.Metadata[domain.MetaKeyCorporateTarget] == "true" {
				corpTargets[sm.TargetID] = true
			}
		case domain.SampleKindDNS:
			dnsSamples = append(dnsSamples, sm)
		case domain.SampleKindThroughput:
			if !sm.Success {
				continue
			}
			cp := sm
			dir := domain.ThroughputDirection(sm.Metadata[domain.MetaKeyDirection])
			if dir == domain.DirectionDownload || sm.TargetID == string(domain.DirectionDownload) {
				if latestDL == nil || cp.ObservedAt.After(latestDL.ObservedAt) {
					latestDL = &cp
				}
			} else if dir == domain.DirectionUpload || sm.TargetID == string(domain.DirectionUpload) {
				if latestUL == nil || cp.ObservedAt.After(latestUL.ObservedAt) {
					latestUL = &cp
				}
			}
		}
	}

	rttByTarget := make(map[string]domain.RTTStats, len(rttSamplesByTarget))
	totalAttempts := 0
	totalFailures := 0
	rttInterval := cfg.Probes.RTT.Interval.Std()

	if raw.UsedRollups && len(raw.Samples) == 0 && len(raw.Rollups) > 0 {
		// Use precomputed rollups without averaging percentiles across buckets.
		rttByTarget, totalAttempts, totalFailures, latestSample = buildStatsFromRollups(raw.Rollups)
	} else {
		for targetID, list := range rttSamplesByTarget {
			st := domain.ComputeRTTStats(targetID, list, rttInterval)
			rttByTarget[targetID] = st
			totalAttempts += st.Attempts
			totalFailures += st.Failures
		}
	}

	dnsStats := computeDNSStats(dnsSamples)
	totalAttempts += dnsStats.Attempts
	totalFailures += dnsStats.Failures

	adapterSummary := buildAdapterSummary(raw.Adapters, raw.Events)
	anomalies := detectAnomalyIntervals(rttSamplesByTarget, cfg.Analysis.Thresholds, rttInterval)

	// Calculate coverage ratio against expected probe cadence over the window.
	expectedRTT := 0.0
	if rttInterval > 0 {
		expectedRTT = (win.Duration.Seconds() / rttInterval.Seconds()) * float64(requiredTargets)
	}
	expectedDNS := 0.0
	if dnsInt := cfg.Probes.DNS.Interval.Std(); dnsInt > 0 {
		expectedDNS = win.Duration.Seconds() / dnsInt.Seconds()
	}
	expectedTotal := expectedRTT + expectedDNS
	coverage := 0.0
	if expectedTotal > 0 {
		coverage = float64(totalAttempts) / expectedTotal
		if coverage > 1.0 {
			coverage = 1.0
		}
	}

	staleThreshold := rttInterval * time.Duration(cfg.Analysis.StaleMultiplier)
	if staleThreshold <= 0 {
		staleThreshold = 30 * time.Second
	}
	stale := latestSample.IsZero() || nowUTC.Sub(latestSample) > staleThreshold

	var dlMbps, ulMbps *float64
	if latestDL != nil {
		v := latestDL.Value
		dlMbps = &v
	}
	if latestUL != nil {
		v := latestUL.Value
		ulMbps = &v
	}

	return DiagnosticSnapshot{
		Window: win,
		DataQuality: domain.DataQuality{
			CoverageRatio: roundTo(coverage, 4),
			Attempts:      totalAttempts,
			Failures:      totalFailures,
			Stale:         stale,
		},
		RTTByTarget:      rttByTarget,
		CorporateTargets: corpTargets,
		DNS:              dnsStats,
		DownloadMbps:     dlMbps,
		UploadMbps:       ulMbps,
		Adapter:          adapterSummary,
		Events:           raw.Events,
		AnomalyIntervals: anomalies,
		UsedRollups:      raw.UsedRollups,
		LatestSampleTime: latestSample,
	}
}

func buildStatsFromRollups(rollups []domain.Rollup) (map[string]domain.RTTStats, int, int, time.Time) {
	out := make(map[string]domain.RTTStats)
	var totalAtt, totalFail int
	var latest time.Time

	for _, r := range rollups {
		if r.Kind != domain.SampleKindRTT {
			continue
		}
		bucketEnd := r.WindowStart.Add(time.Duration(r.WindowSeconds) * time.Second)
		if bucketEnd.After(latest) {
			latest = bucketEnd
		}
		st := out[r.SubjectID]
		st.TargetID = r.SubjectID
		st.Attempts += int(r.Count)
		st.Failures += int(r.Failures)
		st.Successes += int(r.Count - r.Failures)
		// Never average percentiles across buckets; take conservative max p95/p99 envelope.
		if r.P95 > 0 && (st.P95Ms == nil || r.P95 > *st.P95Ms) {
			v := r.P95
			st.P95Ms = &v
		}
		if r.P99 > 0 && (st.P99Ms == nil || r.P99 > *st.P99Ms) {
			v := r.P99
			st.P99Ms = &v
		}
		if r.Max > 0 && (st.MaxMs == nil || r.Max > *st.MaxMs) {
			v := r.Max
			st.MaxMs = &v
		}
		st.LossRatio = domain.LossRatio(st.Attempts, st.Failures)
		out[r.SubjectID] = st
		totalAtt += int(r.Count)
		totalFail += int(r.Failures)
	}
	return out, totalAtt, totalFail, latest
}

func computeDNSStats(samples []domain.Sample) DNSStats {
	st := DNSStats{Attempts: len(samples)}
	if len(samples) == 0 {
		return st
	}
	vals := make([]float64, 0, len(samples))
	var sum float64
	for _, sm := range samples {
		if sm.ObservedAt.After(st.LatestObs) {
			st.LatestObs = sm.ObservedAt
		}
		if sm.Success {
			st.Successes++
			ms := domain.SampleDurationMs(sm)
			vals = append(vals, ms)
			sum += ms
		} else {
			st.Failures++
		}
	}
	st.FailureRatio = domain.LossRatio(st.Attempts, st.Failures)
	if len(vals) == 0 {
		return st
	}
	sort.Float64s(vals)
	mean := sum / float64(len(vals))
	st.MeanMs = &mean
	st.P50Ms = domain.Percentile(vals, domain.PercentileP50)
	st.P95Ms = domain.Percentile(vals, domain.PercentileP95)
	st.P99Ms = domain.Percentile(vals, domain.PercentileP99)
	return st
}

func buildAdapterSummary(adapters []domain.AdapterSnapshot, events []domain.Event) AdapterSummary {
	sum := AdapterSummary{
		SampleCount: len(adapters),
		ActiveMedia: domain.MediaTypeUnknown,
		VPNState:    domain.VPNStateUnknown,
	}

	var firstSig *int
	for i := range adapters {
		ad := adapters[i]
		sum.ActiveMedia = ad.Media
		sum.Operational = ad.Operational
		sum.VPNState = ad.VPNState
		sum.LatestRxBps = ad.RxBps
		sum.LatestTxBps = ad.TxBps
		if ad.SignalQuality != nil {
			v := *ad.SignalQuality
			if firstSig == nil {
				cp := v
				firstSig = &cp
			}
			cp := v
			sum.SignalQualityLatest = &cp
			if sum.SignalQualityMin == nil || v < *sum.SignalQualityMin {
				m := v
				sum.SignalQualityMin = &m
			}
			if sum.SignalQualityMax == nil || v > *sum.SignalQualityMax {
				m := v
				sum.SignalQualityMax = &m
			}
		}
	}

	if firstSig != nil && sum.SignalQualityLatest != nil {
		drop := *firstSig - *sum.SignalQualityLatest
		if drop > 0 {
			sum.SignalQualityDrop = drop
		}
	}

	for _, ev := range events {
		switch ev.Type {
		case domain.EventWiFiRoaming:
			sum.WiFiRoamingCount++
		case domain.EventVPNTransition:
			sum.VPNTransitions++
			if ev.OccurredAt.After(sum.LatestVPNTransition) {
				sum.LatestVPNTransition = ev.OccurredAt
			}
		case domain.EventAdapterChange:
			sum.AdapterChanges++
		case domain.EventNetworkChange:
			sum.NetworkChanges++
		}
	}
	return sum
}

func detectAnomalyIntervals(rttByTarget map[string][]domain.Sample, th config.ThresholdsConfig, interval time.Duration) []AnomalyInterval {
	var intervals []AnomalyInterval
	maxGap := interval * domain.JitterGapMultiplier
	if maxGap <= 0 {
		maxGap = 15 * time.Second
	}

	for targetID, list := range rttByTarget {
		ordered := make([]domain.Sample, len(list))
		copy(ordered, list)
		sort.Slice(ordered, func(i, j int) bool {
			return ordered[i].ObservedAt.Before(ordered[j].ObservedAt)
		})

		var current *AnomalyInterval
		for _, sm := range ordered {
			isAnomaly := !sm.Success || domain.SampleDurationMs(sm) >= th.DegradedRTTP95Ms
			if !isAnomaly {
				if current != nil {
					intervals = append(intervals, *current)
					current = nil
				}
				continue
			}
			if current == nil || sm.ObservedAt.Sub(current.End) > maxGap {
				if current != nil {
					intervals = append(intervals, *current)
				}
				current = &AnomalyInterval{
					Start:   sm.ObservedAt,
					End:     sm.ObservedAt,
					Subject: targetID,
					Kind:    domain.SampleKindRTT,
					Count:   1,
				}
			} else {
				current.End = sm.ObservedAt
				current.Count++
			}
		}
		if current != nil {
			intervals = append(intervals, *current)
		}
	}
	return intervals
}

// Fingerprint produces a stable cache key for hybrid analysis deduplication.
func (s DiagnosticSnapshot) Fingerprint() string {
	payload := struct {
		Duration   time.Duration
		Attempts   int
		Failures   int
		LatestUnix int64
		Events     int
		Media      domain.MediaType
		VPN        domain.VPNState
	}{
		Duration:   s.Window.Duration,
		Attempts:   s.DataQuality.Attempts,
		Failures:   s.DataQuality.Failures,
		LatestUnix: s.LatestSampleTime.Unix(),
		Events:     len(s.Events),
		Media:      s.Adapter.ActiveMedia,
		VPN:        s.Adapter.VPNState,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func roundTo(val float64, places int) float64 {
	pow := math.Pow(10, float64(places))
	return math.Round(val*pow) / pow
}
