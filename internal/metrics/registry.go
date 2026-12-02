package metrics

import (
	"net/http"
	"runtime"
	"sync"

	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metric and label name constants (normative netpulse_ prefix and base units).
const (
	MetricRTTSeconds          = "netpulse_rtt_seconds"
	MetricProbeAttemptsTotal  = "netpulse_probe_attempts_total"
	MetricJitterSeconds       = "netpulse_jitter_seconds"
	MetricPacketLossRatio     = "netpulse_packet_loss_ratio"
	MetricDNSLookupSeconds    = "netpulse_dns_lookup_seconds"
	MetricDNSAttemptsTotal    = "netpulse_dns_attempts_total"
	MetricThroughputMbps      = "netpulse_throughput_mbps"
	MetricLinkSpeedBps        = "netpulse_link_speed_bps"
	MetricWiFiSignalRatio     = "netpulse_wifi_signal_quality_ratio"
	MetricInterfaceUp         = "netpulse_interface_up"
	MetricVPNConnected        = "netpulse_vpn_connected"
	MetricObservationsDropped = "netpulse_observations_dropped_total"
	MetricProbeLastSuccess    = "netpulse_probe_last_success_timestamp_seconds"
	MetricBuildInfo           = "netpulse_build_info"
	MetricStoreWriteErrors    = "netpulse_store_write_errors_total"
	MetricStoreBatchesWritten = "netpulse_store_batches_written_total"

	LabelTarget    = "target"
	LabelProtocol  = "protocol"
	LabelResult    = "result"
	LabelResolver  = "resolver"
	LabelDirection = "direction"
	LabelInterface = "interface"
	LabelMedia     = "media"
	LabelReason    = "reason"
	LabelProbe     = "probe"
	LabelVersion   = "version"
	LabelCommit    = "commit"
	LabelGoVersion = "go_version"

	DropReasonQueueFull = "queue_full"
)

// BuildInfo carries embedded version metadata exported in netpulse_build_info.
type BuildInfo struct {
	Version string
	Commit  string
}

// Options configures startup-only Prometheus registry settings.
type Options struct {
	RTTBuckets []float64
	DNSBuckets []float64
	Build      BuildInfo
}

// Registry owns the dedicated Prometheus registry and all NetPulse metric collectors.
type Registry struct {
	reg *prometheus.Registry

	rttSeconds          *prometheus.HistogramVec
	probeAttemptsTotal  *prometheus.CounterVec
	jitterSeconds       *prometheus.GaugeVec
	packetLossRatio     *prometheus.GaugeVec
	dnsLookupSeconds    *prometheus.HistogramVec
	dnsAttemptsTotal    *prometheus.CounterVec
	throughputMbps      *prometheus.GaugeVec
	linkSpeedBps        *prometheus.GaugeVec
	wifiSignalRatio     *prometheus.GaugeVec
	interfaceUp         *prometheus.GaugeVec
	vpnCollector        *vpnGaugeCollector
	observationsDropped *prometheus.CounterVec
	probeLastSuccess    *prometheus.GaugeVec
	buildInfo           *prometheus.GaugeVec
	storeWriteErrors    prometheus.Counter
	storeBatchesWritten prometheus.Counter
}

// NewRegistry creates an isolated Prometheus registry with all required NetPulse metrics.
func NewRegistry(opts Options) *Registry {
	reg := prometheus.NewRegistry()

	r := &Registry{
		reg: reg,
		rttSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    MetricRTTSeconds,
			Help:    "Successful probe round-trip time in seconds.",
			Buckets: opts.RTTBuckets,
		}, []string{LabelTarget, LabelProtocol}),
		probeAttemptsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricProbeAttemptsTotal,
			Help: "Total RTT probe attempts partitioned by target, protocol, and result.",
		}, []string{LabelTarget, LabelProtocol, LabelResult}),
		jitterSeconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricJitterSeconds,
			Help: "Latest rolling RTT jitter in seconds per target.",
		}, []string{LabelTarget}),
		packetLossRatio: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricPacketLossRatio,
			Help: "Latest rolling packet loss ratio (0-1) per target.",
		}, []string{LabelTarget}),
		dnsLookupSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    MetricDNSLookupSeconds,
			Help:    "Successful DNS lookup duration in seconds.",
			Buckets: opts.DNSBuckets,
		}, []string{LabelResolver}),
		dnsAttemptsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricDNSAttemptsTotal,
			Help: "Total DNS lookup attempts partitioned by resolver and result.",
		}, []string{LabelResolver, LabelResult}),
		throughputMbps: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricThroughputMbps,
			Help: "Latest controlled throughput measurement in megabits per second.",
		}, []string{LabelDirection}),
		linkSpeedBps: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricLinkSpeedBps,
			Help: "Negotiated receive or transmit link speed in bits per second.",
		}, []string{LabelInterface, LabelDirection, LabelMedia}),
		wifiSignalRatio: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricWiFiSignalRatio,
			Help: "Wi-Fi signal quality normalized to [0, 1].",
		}, []string{LabelInterface}),
		interfaceUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricInterfaceUp,
			Help: "Current operational state of the active network interface (1=up, 0=down).",
		}, []string{LabelInterface, LabelMedia}),
		vpnCollector: newVPNGaugeCollector(),
		observationsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricObservationsDropped,
			Help: "Total observations dropped due to internal backpressure.",
		}, []string{LabelReason}),
		probeLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricProbeLastSuccess,
			Help: "Unix timestamp in seconds of the last successful probe execution.",
		}, []string{LabelProbe}),
		buildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: MetricBuildInfo,
			Help: "Build metadata constant 1.",
		}, []string{LabelVersion, LabelCommit, LabelGoVersion}),
		storeWriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricStoreWriteErrors,
			Help: "Total SQLite batch persistence errors.",
		}),
		storeBatchesWritten: prometheus.NewCounter(prometheus.CounterOpts{
			Name: MetricStoreBatchesWritten,
			Help: "Total SQLite observation batches persisted successfully.",
		}),
	}

	reg.MustRegister(
		r.rttSeconds,
		r.probeAttemptsTotal,
		r.jitterSeconds,
		r.packetLossRatio,
		r.dnsLookupSeconds,
		r.dnsAttemptsTotal,
		r.throughputMbps,
		r.linkSpeedBps,
		r.wifiSignalRatio,
		r.interfaceUp,
		r.vpnCollector,
		r.observationsDropped,
		r.probeLastSuccess,
		r.buildInfo,
		r.storeWriteErrors,
		r.storeBatchesWritten,
	)

	// Pre-initialize zero-valued operational drop counter so Prometheus & Grafana always see the series.
	r.observationsDropped.WithLabelValues(DropReasonQueueFull).Add(0)

	version := opts.Build.Version
	if version == "" {
		version = "dev"
	}
	commit := opts.Build.Commit
	if commit == "" {
		commit = "unknown"
	}
	r.buildInfo.WithLabelValues(version, commit, runtime.Version()).Set(1)

	return r
}

// Gatherer returns the underlying prometheus.Gatherer for scraping and test assertions.
func (r *Registry) Gatherer() prometheus.Gatherer {
	return r.reg
}

// Handler returns the HTTP handler serving /metrics from the application registry.
func (r *Registry) Handler() http.Handler {
	return promhttp.HandlerFor(r.reg, promhttp.HandlerOpts{})
}

// vpnGaugeCollector exports netpulse_vpn_connected as 1 (connected) or 0 (disconnected),
// and omits the metric entirely when VPN state is unknown.
type vpnGaugeCollector struct {
	mu    sync.RWMutex
	state domain.VPNState
	desc  *prometheus.Desc
}

func newVPNGaugeCollector() *vpnGaugeCollector {
	return &vpnGaugeCollector{
		state: domain.VPNStateUnknown,
		desc: prometheus.NewDesc(
			MetricVPNConnected,
			"VPN state: 1 connected, 0 disconnected; absent when unknown.",
			nil,
			nil,
		),
	}
}

func (c *vpnGaugeCollector) Set(state domain.VPNState) {
	c.mu.Lock()
	c.state = state
	c.mu.Unlock()
}

func (c *vpnGaugeCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c *vpnGaugeCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.RLock()
	state := c.state
	c.mu.RUnlock()

	switch state {
	case domain.VPNStateConnected:
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, 1)
	case domain.VPNStateDisconnected:
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, 0)
	default:
		// Absent when unknown per specification.
	}
}
