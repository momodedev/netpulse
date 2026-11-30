package domain

import "time"

// SampleKind identifies the category of a collected measurement sample.
type SampleKind string

const (
	SampleKindRTT        SampleKind = "rtt"
	SampleKindDNS        SampleKind = "dns"
	SampleKindThroughput SampleKind = "throughput"
	SampleKindAdapter    SampleKind = "adapter"
	SampleKindWiFi       SampleKind = "wifi"
)

// Protocol identifies the probe transport protocol.
type Protocol string

const (
	ProtocolTCP  Protocol = "tcp"
	ProtocolICMP Protocol = "icmp"
)

// Unit represents the canonical measurement unit for stored samples and findings.
type Unit string

const (
	UnitNanoseconds  Unit = "ns"
	UnitMilliseconds Unit = "ms"
	UnitSeconds      Unit = "s"
	UnitMbps         Unit = "mbps"
	UnitBps          Unit = "bps"
	UnitRatio        Unit = "ratio"
	UnitDBm          Unit = "dbm"
	UnitPercent      Unit = "percent"
)

// ErrorClass classifies probe failures into stable, low-cardinality categories.
type ErrorClass string

const (
	ErrorClassNone            ErrorClass = ""
	ErrorClassTimeout         ErrorClass = "timeout"
	ErrorClassDNSError        ErrorClass = "dns_error"
	ErrorClassRefused         ErrorClass = "refused"
	ErrorClassUnreachable     ErrorClass = "unreachable"
	ErrorClassICMPUnavailable ErrorClass = "icmp_unavailable"
	ErrorClassHTTPError       ErrorClass = "http_error"
	ErrorClassTLSError        ErrorClass = "tls_error"
	ErrorClassCancelled       ErrorClass = "cancelled"
	ErrorClassOther           ErrorClass = "other"
)

// ProbeResult is the bounded Prometheus result label value.
type ProbeResult string

const (
	ProbeResultSuccess ProbeResult = "success"
	ProbeResultTimeout ProbeResult = "timeout"
	ProbeResultError   ProbeResult = "error"
)

// ResultLabel maps an ErrorClass and success flag to the bounded Prometheus label.
func ResultLabel(success bool, errClass ErrorClass) ProbeResult {
	if success {
		return ProbeResultSuccess
	}
	if errClass == ErrorClassTimeout {
		return ProbeResultTimeout
	}
	return ProbeResultError
}

// ThroughputDirection identifies download vs upload throughput tests.
type ThroughputDirection string

const (
	DirectionDownload ThroughputDirection = "download"
	DirectionUpload   ThroughputDirection = "upload"
)

// LinkDirection identifies receive vs transmit link rates.
type LinkDirection string

const (
	LinkDirectionRx LinkDirection = "rx"
	LinkDirectionTx LinkDirection = "tx"
)

// VPNState describes the heuristically detected VPN connection status.
type VPNState string

const (
	VPNStateConnected    VPNState = "connected"
	VPNStateDisconnected VPNState = "disconnected"
	VPNStateUnknown      VPNState = "unknown"
)

// MediaType classifies a network interface medium with low cardinality.
type MediaType string

const (
	MediaTypeWiFi     MediaType = "wifi"
	MediaTypeEthernet MediaType = "ethernet"
	MediaTypeCellular MediaType = "cellular"
	MediaTypeTunnel   MediaType = "tunnel"
	MediaTypeLoopback MediaType = "loopback"
	MediaTypeOther    MediaType = "other"
	MediaTypeUnknown  MediaType = "unknown"
)

// ObservationKind distinguishes observation payloads on the internal event bus.
type ObservationKind int

const (
	ObservationSample ObservationKind = iota + 1
	ObservationAdapter
	ObservationEvent
)

// MetadataKey defines canonical keys for Sample and Event metadata maps.
const (
	MetaKeyProtocol        = "protocol"
	MetaKeyResolvedIP      = "resolved_ip"
	MetaKeyTargetHost      = "target_host"
	MetaKeyResolverID      = "resolver_id"
	MetaKeyQueryName       = "query_name"
	MetaKeyAnswerCount     = "answer_count"
	MetaKeyDirection       = "direction"
	MetaKeyBytes           = "bytes"
	MetaKeyWarmupBytes     = "warmup_bytes"
	MetaKeyWarmupNs        = "warmup_ns"
	MetaKeyHeaderNs        = "header_ns"
	MetaKeyCorporateTarget = "corporate_target"
	MetaKeyDurationNs      = "duration_ns"
)

// Sample is a single timestamped probe measurement.
// Durations are stored in integer nanoseconds internally via DurationNs;
// Value holds the numeric value in Unit for general persistence.
type Sample struct {
	ID         int64
	ObservedAt time.Time
	Kind       SampleKind
	TargetID   string
	Protocol   Protocol
	Value      float64
	DurationNs int64
	Unit       Unit
	Success    bool
	ErrorClass ErrorClass
	Metadata   map[string]string
}

// AdapterSnapshot captures the active network adapter, Wi-Fi, and VPN state.
type AdapterSnapshot struct {
	ObservedAt       time.Time
	InterfaceHash    string
	InterfaceLabel   string
	Media            MediaType
	Operational      bool
	RxBps            uint64
	TxBps            uint64
	SignalQuality    *int
	EstimatedRSSIDBm *int
	VPNState         VPNState
	NetworkHash      string
	Metered          bool
	PHYType          string
	BytesIn          uint64
	BytesOut         uint64
	ErrorsIn         uint64
	ErrorsOut        uint64
}

// Observation is the envelope passed from probes to the aggregator over the bounded channel.
type Observation struct {
	Kind      ObservationKind
	ProbeName string
	Priority  bool
	Sample    *Sample
	Adapter   *AdapterSnapshot
	Event     *Event
}

// Rollup holds pre-aggregated statistics over a fixed time bucket.
type Rollup struct {
	WindowStart   time.Time
	WindowSeconds int64
	Kind          SampleKind
	SubjectID     string
	Count         int64
	Failures      int64
	Min           float64
	Mean          float64
	P50           float64
	P95           float64
	P99           float64
	Max           float64
}

// Batch is a group of observations persisted atomically by the store writer.
type Batch struct {
	Samples  []Sample
	Adapters []AdapterSnapshot
	Events   []Event
	Rollups  []Rollup
}

// Empty reports whether the batch contains no records.
func (b Batch) Empty() bool {
	return len(b.Samples) == 0 && len(b.Adapters) == 0 && len(b.Events) == 0 && len(b.Rollups) == 0
}

// LatestState holds the most recent observed state across probe families.
type LatestState struct {
	UpdatedAt         time.Time
	Adapter           *AdapterSnapshot
	LatestRTTByTarget map[string]Sample
	LatestDNS         *Sample
	LatestDownload    *Sample
	LatestUpload      *Sample
	LastDiagnosis     *Report
}

// Snapshot holds raw and/or rolled-up telemetry queried for an analysis window.
type Snapshot struct {
	From        time.Time
	To          time.Time
	Samples     []Sample
	Adapters    []AdapterSnapshot
	Events      []Event
	Rollups     []Rollup
	UsedRollups bool
}
