package aggregator

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/metrics"
	"github.com/netpulse/netpulse-win/internal/store"
)

const (
	dropLogCooldown      = 30 * time.Second
	linkRateChangeFactor = 0.25
)

// Aggregator is the single normalization point for probe observations.
// It enforces bounded-queue backpressure (dropping oldest non-event samples while
// preserving high-priority events), detects adapter/VPN state transitions, updates
// Prometheus metrics and latest state, and flushes batches to SQLite.
type Aggregator struct {
	cfg     config.Config
	st      store.Store
	metrics *metrics.Registry
	logger  *slog.Logger

	// Bounded queues: normal samples use drop-oldest ring semantics; high-priority
	// events are kept in a dedicated queue so transitions/diagnoses are never silently dropped.
	queueMu      sync.Mutex
	sampleQueue  []domain.Observation
	eventQueue   []domain.Observation
	notifyCh     chan struct{}
	closed       bool
	lastDropLog  time.Time
	droppedTotal int64

	stateMu     sync.RWMutex
	latest      domain.LatestState
	prevAdapter *domain.AdapterSnapshot
	rttHistory  map[string][]domain.Sample

	doneCh chan struct{}
}

// New constructs an Aggregator bound to store, metrics registry, and logger.
func New(cfg config.Config, st store.Store, reg *metrics.Registry, logger *slog.Logger) *Aggregator {
	if logger == nil {
		logger = slog.Default()
	}
	return &Aggregator{
		cfg:         cfg,
		st:          st,
		metrics:     reg,
		logger:      logger,
		sampleQueue: make([]domain.Observation, 0, cfg.Storage.ChannelCapacity),
		eventQueue:  make([]domain.Observation, 0, 64),
		notifyCh:    make(chan struct{}, 1),
		latest: domain.LatestState{
			LatestRTTByTarget: make(map[string]domain.Sample),
		},
		rttHistory: make(map[string][]domain.Sample),
		doneCh:     make(chan struct{}),
	}
}

// Submit enqueues an observation without blocking callers or shutdown.
// If the sample buffer is at capacity, the oldest non-event observation is evicted,
// netpulse_observations_dropped_total is incremented, and a rate-limited warning is logged.
func (a *Aggregator) Submit(obs domain.Observation) {
	a.queueMu.Lock()
	if a.closed {
		a.queueMu.Unlock()
		return
	}

	if obs.Priority || obs.Kind == domain.ObservationEvent || obs.Kind == domain.ObservationAdapter {
		a.eventQueue = append(a.eventQueue, obs)
	} else {
		capLimit := a.cfg.Storage.ChannelCapacity
		if capLimit <= 0 {
			capLimit = config.DefaultChannelCapacity
		}
		if len(a.sampleQueue) >= capLimit {
			// Drop oldest non-event sample.
			copy(a.sampleQueue, a.sampleQueue[1:])
			a.sampleQueue[len(a.sampleQueue)-1] = obs
			a.droppedTotal++
			if a.metrics != nil {
				a.metrics.IncDropped(metrics.DropReasonQueueFull)
			}
			now := time.Now()
			if now.Sub(a.lastDropLog) >= dropLogCooldown {
				a.lastDropLog = now
				a.logger.Warn("observation queue full; dropped oldest non-event sample",
					"dropped_total", a.droppedTotal,
					"capacity", capLimit,
				)
			}
		} else {
			a.sampleQueue = append(a.sampleQueue, obs)
		}
	}
	a.queueMu.Unlock()

	select {
	case a.notifyCh <- struct{}{}:
	default:
	}
}

// Start launches the single writer/normalizer goroutine. Call CloseAndDrain after
// stopping producers to drain and flush all remaining observations.
func (a *Aggregator) Start(ctx context.Context) {
	go a.run(ctx)
}

// CloseAndDrain signals that no more observations will arrive, waits for the writer
// to flush queued observations, and respects waitCtx.
func (a *Aggregator) CloseAndDrain(waitCtx context.Context) error {
	a.queueMu.Lock()
	a.closed = true
	a.queueMu.Unlock()

	select {
	case a.notifyCh <- struct{}{}:
	default:
	}

	select {
	case <-a.doneCh:
		return nil
	case <-waitCtx.Done():
		return waitCtx.Err()
	}
}

// Latest returns a snapshot of the most recent normalized state.
func (a *Aggregator) Latest() domain.LatestState {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()

	cp := domain.LatestState{
		UpdatedAt:         a.latest.UpdatedAt,
		LatestRTTByTarget: make(map[string]domain.Sample, len(a.latest.LatestRTTByTarget)),
	}
	if a.latest.Adapter != nil {
		ad := *a.latest.Adapter
		cp.Adapter = &ad
	}
	for k, v := range a.latest.LatestRTTByTarget {
		cp.LatestRTTByTarget[k] = v
	}
	if a.latest.LatestDNS != nil {
		d := *a.latest.LatestDNS
		cp.LatestDNS = &d
	}
	if a.latest.LatestDownload != nil {
		dl := *a.latest.LatestDownload
		cp.LatestDownload = &dl
	}
	if a.latest.LatestUpload != nil {
		ul := *a.latest.LatestUpload
		cp.LatestUpload = &ul
	}
	return cp
}

// IsMetered reports whether the latest observed active adapter is metered.
func (a *Aggregator) IsMetered() bool {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	return a.latest.Adapter != nil && a.latest.Adapter.Metered
}

func (a *Aggregator) run(ctx context.Context) {
	defer close(a.doneCh)

	flushInterval := a.cfg.Storage.BatchFlushInterval.Std()
	if flushInterval <= 0 {
		flushInterval = config.DefaultBatchFlushInterval
	}
	batchSize := a.cfg.Storage.BatchSize
	if batchSize <= 0 {
		batchSize = config.DefaultBatchSize
	}

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	var pending domain.Batch
	pendingCount := 0

	flush := func(flushCtx context.Context) {
		if pending.Empty() {
			return
		}
		if a.st != nil {
			if err := a.st.Append(flushCtx, pending); err != nil {
				if a.metrics != nil {
					a.metrics.IncStoreWriteError()
				}
				a.logger.Error("failed to persist observation batch", "error", err)
			} else if a.metrics != nil {
				a.metrics.IncStoreBatchWritten()
			}
		}
		pending = domain.Batch{}
		pendingCount = 0
	}

	drainQueues := func() bool {
		a.queueMu.Lock()
		events := a.eventQueue
		samples := a.sampleQueue
		a.eventQueue = make([]domain.Observation, 0, 64)
		a.sampleQueue = make([]domain.Observation, 0, a.cfg.Storage.ChannelCapacity)
		closed := a.closed
		a.queueMu.Unlock()

		// Process high-priority events first.
		for _, obs := range events {
			a.normalize(obs, &pending)
			pendingCount++
			if pendingCount >= batchSize {
				flush(context.Background())
			}
		}
		for _, obs := range samples {
			a.normalize(obs, &pending)
			pendingCount++
			if pendingCount >= batchSize {
				flush(context.Background())
			}
		}
		return closed
	}

	for {
		select {
		case <-a.notifyCh:
			if closed := drainQueues(); closed {
				flush(context.Background())
				return
			}
		case <-ticker.C:
			closed := drainQueues()
			flush(context.Background())
			if closed {
				return
			}
		case <-ctx.Done():
			_ = drainQueues()
			flush(context.Background())
			return
		}
	}
}

func (a *Aggregator) normalize(obs domain.Observation, batch *domain.Batch) {
	switch obs.Kind {
	case domain.ObservationSample:
		if obs.Sample == nil {
			return
		}
		sm := *obs.Sample
		batch.Samples = append(batch.Samples, sm)
		a.handleSample(obs.ProbeName, sm)

	case domain.ObservationAdapter:
		if obs.Adapter == nil {
			return
		}
		ad := *obs.Adapter
		batch.Adapters = append(batch.Adapters, ad)
		events := a.handleAdapter(obs.ProbeName, ad)
		batch.Events = append(batch.Events, events...)

	case domain.ObservationEvent:
		if obs.Event == nil {
			return
		}
		batch.Events = append(batch.Events, *obs.Event)
	}
}

func (a *Aggregator) handleSample(probeName string, sm domain.Sample) {
	a.stateMu.Lock()
	if sm.ObservedAt.After(a.latest.UpdatedAt) {
		a.latest.UpdatedAt = sm.ObservedAt
	}

	var rttStats *domain.RTTStats
	switch sm.Kind {
	case domain.SampleKindRTT:
		a.latest.LatestRTTByTarget[sm.TargetID] = sm
		hist := append(a.rttHistory[sm.TargetID], sm)
		cutoff := sm.ObservedAt.Add(-a.cfg.Probes.RTT.LossWindow.Std())
		kept := hist[:0]
		for _, item := range hist {
			if !item.ObservedAt.Before(cutoff) {
				kept = append(kept, item)
			}
		}
		a.rttHistory[sm.TargetID] = kept
		st := domain.ComputeRTTStats(sm.TargetID, kept, a.cfg.Probes.RTT.Interval.Std())
		rttStats = &st

	case domain.SampleKindDNS:
		cp := sm
		a.latest.LatestDNS = &cp

	case domain.SampleKindThroughput:
		cp := sm
		dir := domain.ThroughputDirection(sm.Metadata[domain.MetaKeyDirection])
		if dir == domain.DirectionDownload || sm.TargetID == string(domain.DirectionDownload) {
			a.latest.LatestDownload = &cp
		} else if dir == domain.DirectionUpload || sm.TargetID == string(domain.DirectionUpload) {
			a.latest.LatestUpload = &cp
		}
	}
	a.stateMu.Unlock()

	if a.metrics == nil {
		return
	}
	switch sm.Kind {
	case domain.SampleKindRTT:
		a.metrics.ObserveRTT(sm)
		if rttStats != nil {
			a.metrics.SetRollingRTTStats(sm.TargetID, *rttStats)
		}
	case domain.SampleKindDNS:
		a.metrics.ObserveDNS(sm)
	case domain.SampleKindThroughput:
		a.metrics.SetThroughput(sm)
	}
	if sm.Success {
		a.metrics.SetProbeLastSuccess(probeName, sm.ObservedAt)
	}
}

func (a *Aggregator) handleAdapter(probeName string, ad domain.AdapterSnapshot) []domain.Event {
	a.stateMu.Lock()
	prev := a.prevAdapter
	cp := ad
	a.prevAdapter = &cp
	a.latest.Adapter = &cp
	if ad.ObservedAt.After(a.latest.UpdatedAt) {
		a.latest.UpdatedAt = ad.ObservedAt
	}
	a.stateMu.Unlock()

	if a.metrics != nil {
		a.metrics.ObserveAdapter(ad)
		a.metrics.SetProbeLastSuccess(probeName, ad.ObservedAt)
	}

	if prev == nil {
		return nil
	}

	var events []domain.Event
	if prev.InterfaceHash != ad.InterfaceHash {
		events = append(events, domain.Event{
			OccurredAt: ad.ObservedAt,
			Type:       domain.EventAdapterChange,
			Severity:   domain.SeverityInfo,
			SubjectID:  ad.InterfaceLabel,
			Details: map[string]string{
				"from_media": string(prev.Media),
				"to_media":   string(ad.Media),
			},
		})
	}
	if prev.NetworkHash != ad.NetworkHash && (prev.NetworkHash != "" || ad.NetworkHash != "") {
		evType := domain.EventNetworkChange
		if prev.Media == domain.MediaTypeWiFi && ad.Media == domain.MediaTypeWiFi && prev.InterfaceHash == ad.InterfaceHash {
			evType = domain.EventWiFiRoaming
		}
		events = append(events, domain.Event{
			OccurredAt: ad.ObservedAt,
			Type:       evType,
			Severity:   domain.SeverityInfo,
			SubjectID:  ad.InterfaceLabel,
			Details: map[string]string{
				"media": string(ad.Media),
			},
		})
	}
	if prev.VPNState != ad.VPNState {
		events = append(events, domain.Event{
			OccurredAt: ad.ObservedAt,
			Type:       domain.EventVPNTransition,
			Severity:   domain.SeverityWarning,
			SubjectID:  "vpn",
			Details: map[string]string{
				"from": string(prev.VPNState),
				"to":   string(ad.VPNState),
			},
		})
	}
	if prev.Operational != ad.Operational {
		events = append(events, domain.Event{
			OccurredAt: ad.ObservedAt,
			Type:       domain.EventConnectivityChange,
			Severity:   domain.SeverityWarning,
			SubjectID:  ad.InterfaceLabel,
			Details: map[string]string{
				"operational": strconv.FormatBool(ad.Operational),
			},
		})
	}
	if significantLinkRateChange(prev.RxBps, ad.RxBps) || significantLinkRateChange(prev.TxBps, ad.TxBps) {
		events = append(events, domain.Event{
			OccurredAt: ad.ObservedAt,
			Type:       domain.EventLinkRateChange,
			Severity:   domain.SeverityInfo,
			SubjectID:  ad.InterfaceLabel,
			Details: map[string]string{
				"from_rx_bps": fmt.Sprintf("%d", prev.RxBps),
				"to_rx_bps":   fmt.Sprintf("%d", ad.RxBps),
				"from_tx_bps": fmt.Sprintf("%d", prev.TxBps),
				"to_tx_bps":   fmt.Sprintf("%d", ad.TxBps),
			},
		})
	}
	return events
}

func significantLinkRateChange(prev, curr uint64) bool {
	if prev == 0 || curr == 0 || prev == curr {
		return false
	}
	diff := float64(prev) - float64(curr)
	if diff < 0 {
		diff = -diff
	}
	return diff/float64(prev) >= linkRateChangeFactor
}
