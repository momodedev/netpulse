package metrics

import (
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
	dto "github.com/prometheus/client_model/go"
)

func gatherMap(t *testing.T, reg *Registry) map[string]*dto.MetricFamily {
	t.Helper()
	fams, err := reg.Gatherer().Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	m := make(map[string]*dto.MetricFamily, len(fams))
	for _, f := range fams {
		m[f.GetName()] = f
	}
	return m
}

func TestRegistryExportsRequiredFamiliesAndVPNUnknownOmitted(t *testing.T) {
	reg := NewRegistry(Options{
		RTTBuckets: config.DefaultRTTBucketsSeconds(),
		DNSBuckets: config.DefaultDNSBucketsSeconds(),
		Build:      BuildInfo{Version: "1.0.0", Commit: "abc1234"},
	})

	now := time.Now().UTC()
	reg.ObserveRTT(domain.Sample{
		ObservedAt: now,
		Kind:       domain.SampleKindRTT,
		TargetID:   "corp-edge",
		Protocol:   domain.ProtocolTCP,
		DurationNs: int64(25 * time.Millisecond),
		Unit:       domain.UnitMilliseconds,
		Success:    true,
	})
	loss := 0.02
	jitter := 5.0
	reg.SetRollingRTTStats("corp-edge", domain.RTTStats{LossRatio: &loss, JitterMs: &jitter})
	reg.ObserveDNS(domain.Sample{
		ObservedAt: now,
		Kind:       domain.SampleKindDNS,
		TargetID:   "system",
		DurationNs: int64(15 * time.Millisecond),
		Unit:       domain.UnitMilliseconds,
		Success:    true,
	})
	reg.SetThroughput(domain.Sample{
		ObservedAt: now,
		Kind:       domain.SampleKindThroughput,
		TargetID:   "download",
		Value:      120.5,
		Unit:       domain.UnitMbps,
		Success:    true,
	})
	sig := 80
	reg.ObserveAdapter(domain.AdapterSnapshot{
		ObservedAt:     now,
		InterfaceLabel: "wifi0",
		Media:          domain.MediaTypeWiFi,
		Operational:    true,
		RxBps:          866_000_000,
		TxBps:          866_000_000,
		SignalQuality:  &sig,
		VPNState:       domain.VPNStateUnknown,
	})
	reg.IncDropped(DropReasonQueueFull)
	reg.SetProbeLastSuccess("rtt", now)

	fams := gatherMap(t, reg)

	// VPN unknown must NOT emit netpulse_vpn_connected.
	if _, ok := fams[MetricVPNConnected]; ok {
		t.Fatalf("expected %s absent when VPN state is unknown", MetricVPNConnected)
	}

	// Switch VPN to connected -> metric must appear with value 1.
	reg.ObserveAdapter(domain.AdapterSnapshot{
		ObservedAt:     now,
		InterfaceLabel: "wifi0",
		Media:          domain.MediaTypeWiFi,
		Operational:    true,
		VPNState:       domain.VPNStateConnected,
	})
	fams = gatherMap(t, reg)

	required := []string{
		MetricRTTSeconds,
		MetricProbeAttemptsTotal,
		MetricJitterSeconds,
		MetricPacketLossRatio,
		MetricDNSLookupSeconds,
		MetricDNSAttemptsTotal,
		MetricThroughputMbps,
		MetricLinkSpeedBps,
		MetricWiFiSignalRatio,
		MetricInterfaceUp,
		MetricVPNConnected,
		MetricObservationsDropped,
		MetricProbeLastSuccess,
		MetricBuildInfo,
	}
	for _, name := range required {
		if _, ok := fams[name]; !ok {
			t.Errorf("missing expected metric family %q", name)
		}
	}
}
