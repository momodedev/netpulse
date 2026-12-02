package metrics

import (
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

// ObserveRTT records an RTT probe attempt and, if successful, observes its latency in seconds.
func (r *Registry) ObserveRTT(sample domain.Sample) {
	proto := string(sample.Protocol)
	if proto == "" {
		proto = string(domain.ProtocolTCP)
	}
	res := string(domain.ResultLabel(sample.Success, sample.ErrorClass))
	r.probeAttemptsTotal.WithLabelValues(sample.TargetID, proto, res).Inc()
	if sample.Success {
		secs := domain.SampleDurationMs(sample) / float64(time.Second/time.Millisecond)
		r.rttSeconds.WithLabelValues(sample.TargetID, proto).Observe(secs)
	}
}

// SetRollingRTTStats updates rolling jitter (in seconds) and packet loss ratio gauges.
func (r *Registry) SetRollingRTTStats(targetID string, stats domain.RTTStats) {
	if stats.LossRatio != nil {
		r.packetLossRatio.WithLabelValues(targetID).Set(*stats.LossRatio)
	}
	if stats.JitterMs != nil {
		r.jitterSeconds.WithLabelValues(targetID).Set(*stats.JitterMs / float64(time.Second/time.Millisecond))
	}
}

// ObserveDNS records a DNS lookup attempt and, if successful, observes latency in seconds.
func (r *Registry) ObserveDNS(sample domain.Sample) {
	resolver := sample.TargetID
	if resolver == "" {
		resolver = "system"
	}
	res := string(domain.ResultLabel(sample.Success, sample.ErrorClass))
	r.dnsAttemptsTotal.WithLabelValues(resolver, res).Inc()
	if sample.Success {
		secs := domain.SampleDurationMs(sample) / float64(time.Second/time.Millisecond)
		r.dnsLookupSeconds.WithLabelValues(resolver).Observe(secs)
	}
}

// SetThroughput updates the throughput Mbps gauge for download or upload.
func (r *Registry) SetThroughput(sample domain.Sample) {
	if !sample.Success {
		return
	}
	dir := sample.Metadata[domain.MetaKeyDirection]
	if dir == "" {
		dir = sample.TargetID
	}
	r.throughputMbps.WithLabelValues(dir).Set(sample.Value)
}

// ObserveAdapter updates interface operational status, negotiated link speeds,
// normalized Wi-Fi signal quality, and VPN connection status using bounded labels only.
// Previous active-interface label sets are reset so inactive adapters do not stay stuck at 1.
func (r *Registry) ObserveAdapter(snap domain.AdapterSnapshot) {
	iface := snap.InterfaceLabel
	if iface == "" {
		iface = "other0"
	}
	media := string(snap.Media)
	if media == "" {
		media = string(domain.MediaTypeUnknown)
	}

	upVal := 0.0
	if snap.Operational {
		upVal = 1.0
	}
	r.interfaceUp.Reset()
	r.linkSpeedBps.Reset()
	r.interfaceUp.WithLabelValues(iface, media).Set(upVal)
	r.linkSpeedBps.WithLabelValues(iface, string(domain.LinkDirectionRx), media).Set(float64(snap.RxBps))
	r.linkSpeedBps.WithLabelValues(iface, string(domain.LinkDirectionTx), media).Set(float64(snap.TxBps))

	if snap.SignalQuality != nil {
		ratio := float64(*snap.SignalQuality) / float64(domain.WLANSignalQualityMax)
		if ratio < 0 {
			ratio = 0
		}
		if ratio > 1 {
			ratio = 1
		}
		r.wifiSignalRatio.WithLabelValues(iface).Set(ratio)
	} else {
		r.wifiSignalRatio.Reset()
	}

	r.vpnCollector.Set(snap.VPNState)
}

// SetProbeLastSuccess records the Unix timestamp of the last successful run for a probe family.
func (r *Registry) SetProbeLastSuccess(probeName string, ts time.Time) {
	if probeName == "" || ts.IsZero() {
		return
	}
	r.probeLastSuccess.WithLabelValues(probeName).Set(float64(ts.UTC().Unix()))
}

// IncDropped increments the backpressure drop counter.
func (r *Registry) IncDropped(reason string) {
	if reason == "" {
		reason = DropReasonQueueFull
	}
	r.observationsDropped.WithLabelValues(reason).Inc()
}

// IncStoreWriteError increments the SQLite persistence failure counter.
func (r *Registry) IncStoreWriteError() {
	r.storeWriteErrors.Inc()
}

// IncStoreBatchWritten increments the successful SQLite batch persistence counter.
func (r *Registry) IncStoreBatchWritten() {
	r.storeBatchesWritten.Inc()
}
