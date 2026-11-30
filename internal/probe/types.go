package probe

import (
	"context"
	"errors"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

// Probe family identifiers used in scheduler logs and Prometheus probe staleness metrics.
const (
	NameRTT        = "rtt"
	NameDNS        = "dns"
	NameAdapter    = "adapter"
	NameThroughput = "throughput"
)

// Sentinel errors returned by platform collectors when a capability is unavailable.
var (
	ErrICMPUnavailable = errors.New("icmp unavailable")
	ErrWiFiUnavailable = errors.New("wifi unavailable")
)

// Probe is the minimal mockable interface implemented by every collector family.
type Probe interface {
	Name() string
	Run(ctx context.Context) ([]domain.Observation, error)
}

// Clock abstracts wall-clock time and timers for deterministic testing.
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

// Timer represents a single-shot timer compatible with time.Timer.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

// RealClock implements Clock using the standard time package.
type RealClock struct{}

// Now returns the current UTC time.
func (RealClock) Now() time.Time { return time.Now().UTC() }

// NewTimer creates a standard time.Timer wrapped in Timer.
func (RealClock) NewTimer(d time.Duration) Timer {
	return &realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r *realTimer) C() <-chan time.Time        { return r.t.C }
func (r *realTimer) Stop() bool                 { return r.t.Stop() }
func (r *realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }

// ICMPResult holds the outcome of a single ICMP echo probe.
type ICMPResult struct {
	RTT        time.Duration
	ResolvedIP string
	ErrorClass domain.ErrorClass
	Success    bool
}

// ICMPEchoer executes an ICMP echo request without requiring raw-socket privileges.
type ICMPEchoer interface {
	Ping(ctx context.Context, host string, timeout time.Duration) (ICMPResult, error)
}

// WiFiInfo represents Native Wi-Fi association attributes for an active WLAN interface.
type WiFiInfo struct {
	InterfaceGUID string
	SSID          string
	BSSID         string
	PHYType       string
	SignalQuality int
	RxRateKbps    uint32
	TxRateKbps    uint32
}

// AdapterInfo represents raw active network adapter state prior to privacy hashing.
type AdapterInfo struct {
	InterfaceID string
	Alias       string
	Description string
	Media       domain.MediaType
	Operational bool
	RxBps       uint64
	TxBps       uint64
	VPNState    domain.VPNState
	NetworkID   string
	Metered     bool
	BytesIn     uint64
	BytesOut    uint64
	ErrorsIn    uint64
	ErrorsOut   uint64
}

// AdapterReader queries the host OS for the active route-bearing interface and VPN state.
type AdapterReader interface {
	ReadActive(ctx context.Context) (AdapterInfo, error)
}

// WiFiReader queries the host OS for current Wi-Fi association metrics.
type WiFiReader interface {
	ReadCurrent(ctx context.Context) (*WiFiInfo, error)
}
