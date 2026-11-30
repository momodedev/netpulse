package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

type fakeICMP struct {
	res ICMPResult
	err error
}

func (f fakeICMP) Ping(_ context.Context, _ string, _ time.Duration) (ICMPResult, error) {
	return f.res, f.err
}

func TestRTTProbeLocalTCPAndOptionalICMP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Also pick a closed port to test refusal classification.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	_, closedPortStr, _ := net.SplitHostPort(closedLn.Addr().String())
	closedPort, _ := strconv.Atoi(closedPortStr)
	_ = closedLn.Close()

	p := NewRTTProbe(config.RTTProbeConfig{
		Interval:      config.Duration(5 * time.Second),
		Timeout:       config.Duration(2 * time.Second),
		SamplesPerRun: 1,
		Targets: []config.RTTTarget{
			{ID: "local-ok", Host: host, Port: port, Protocol: domain.ProtocolTCP},
			{ID: "local-refused", Host: host, Port: closedPort, Protocol: domain.ProtocolTCP},
			{ID: "opt-icmp", Host: host, Protocol: domain.ProtocolICMP, Optional: true},
		},
	}, RealClock{}, fakeICMP{err: ErrICMPUnavailable})

	obs, err := p.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(obs) != 3 {
		t.Fatalf("expected 3 observations, got %d", len(obs))
	}
	if obs[0].Sample == nil || !obs[0].Sample.Success || obs[0].Sample.TargetID != "local-ok" {
		t.Fatalf("expected successful tcp sample, got %+v", obs[0])
	}
	if obs[1].Sample == nil || obs[1].Sample.Success || obs[1].Sample.ErrorClass != domain.ErrorClassRefused {
		t.Fatalf("expected refused tcp sample, got %+v", obs[1].Sample)
	}
	if obs[2].Kind != domain.ObservationEvent || obs[2].Event == nil || obs[2].Event.Type != domain.EventICMPUnavailable || !obs[2].Priority {
		t.Fatalf("expected high-priority ICMP unavailable event, got %+v", obs[2])
	}
}

func TestDNSProbeRotatesNames(t *testing.T) {
	var seen []string
	p := NewDNSProbe(config.DNSProbeConfig{
		Interval:   config.Duration(15 * time.Second),
		Timeout:    config.Duration(2 * time.Second),
		Names:      []string{"alpha.local", "beta.local"},
		ResolverID: "test-resolver",
	}, RealClock{}).WithLookupFunc(func(_ context.Context, host string) ([]net.IPAddr, error) {
		seen = append(seen, host)
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	})

	for i := 0; i < 3; i++ {
		obs, err := p.Run(context.Background())
		if err != nil || len(obs) != 1 || !obs[0].Sample.Success {
			t.Fatalf("run %d failed: obs=%+v err=%v", i, obs, err)
		}
		if obs[0].Sample.Metadata[domain.MetaKeyAnswerCount] != "1" {
			t.Fatalf("expected answer_count=1, got %+v", obs[0].Sample.Metadata)
		}
	}
	if len(seen) != 3 || seen[0] != "alpha.local" || seen[1] != "beta.local" || seen[2] != "alpha.local" {
		t.Fatalf("unexpected rotation order: %v", seen)
	}
}

type blockingProbe struct {
	name      string
	inFlight  atomic.Int32
	maxActive atomic.Int32
	calls     atomic.Int32
	delay     time.Duration
}

func (b *blockingProbe) Name() string { return b.name }

func (b *blockingProbe) Run(ctx context.Context) ([]domain.Observation, error) {
	cur := b.inFlight.Add(1)
	defer b.inFlight.Add(-1)
	for {
		prev := b.maxActive.Load()
		if cur <= prev || b.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	b.calls.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(b.delay):
		return []domain.Observation{{
			Kind:      domain.ObservationSample,
			ProbeName: b.name,
			Sample:    &domain.Sample{Kind: domain.SampleKindRTT, TargetID: "t1", Success: true, ObservedAt: time.Now().UTC()},
		}}, nil
	}
}

func TestSchedulerSingleFlightAndGracefulStop(t *testing.T) {
	bp := &blockingProbe{name: NameRTT, delay: 30 * time.Millisecond}
	var count atomic.Int32
	sched := NewScheduler(RealClock{}, 42, func(_ domain.Observation) {
		count.Add(1)
	}, nil, Job{
		Probe:       bp,
		Interval:    10 * time.Millisecond,
		Timeout:     200 * time.Millisecond,
		JitterRatio: 0,
		RunOnStart:  true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	sched.Start(ctx)
	if !sched.Started() {
		t.Fatalf("expected scheduler started")
	}
	time.Sleep(110 * time.Millisecond)
	cancel()

	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	if err := sched.Wait(waitCtx); err != nil {
		t.Fatalf("scheduler wait failed: %v", err)
	}
	if bp.maxActive.Load() > 1 {
		t.Fatalf("expected single-flight execution, observed max concurrent %d", bp.maxActive.Load())
	}
	if bp.calls.Load() == 0 || count.Load() == 0 {
		t.Fatalf("expected observations emitted, calls=%d obs=%d", bp.calls.Load(), count.Load())
	}
}

func TestThroughputProbeHTTPSDownloadUploadAndSemaphore(t *testing.T) {
	payload := make([]byte, 256*1024)
	var uploadStarted = make(chan struct{}, 1)
	var releaseUpload = make(chan struct{})
	var holdUpload atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/download":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "/upload":
			if holdUpload.Load() {
				select {
				case uploadStarted <- struct{}{}:
				default:
				}
				<-releaseUpload
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.ThroughputProbeConfig{
		Enabled:     true,
		Interval:    config.Duration(time.Minute),
		DownloadURL: srv.URL + "/download",
		UploadURL:   srv.URL + "/upload",
		MaxBytes:    256 * 1024,
		MinBytes:    16 * 1024,
		WarmupBytes: 32 * 1024,
		Timeout:     config.Duration(5 * time.Second),
	}

	metered := false
	tp, err := NewThroughputProbe(cfg, RealClock{}, func() bool { return metered })
	if err != nil {
		t.Fatalf("new throughput probe: %v", err)
	}
	tp.WithHTTPClient(srv.Client())

	obs, err := tp.Run(context.Background())
	if err != nil {
		t.Fatalf("throughput run: %v", err)
	}
	if len(obs) != 2 {
		t.Fatalf("expected download + upload observations, got %d", len(obs))
	}
	for _, o := range obs {
		if o.Sample == nil || !o.Sample.Success || o.Sample.Value <= 0 {
			t.Fatalf("expected positive mbps sample, got %+v", o.Sample)
		}
	}

	// Metered network skips scheduled runs.
	metered = true
	obsMetered, err := tp.Run(context.Background())
	if err != nil || len(obsMetered) != 0 {
		t.Fatalf("expected metered skip, got len=%d err=%v", len(obsMetered), err)
	}
	metered = false

	// Semaphore(1) prevents overlapping TriggerOnce calls.
	holdUpload.Store(true)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = tp.TriggerOnce(context.Background())
	}()
	<-uploadStarted
	_, busyErr := tp.TriggerOnce(context.Background())
	close(releaseUpload)
	wg.Wait()
	if !errors.Is(busyErr, domain.ErrThroughputBusy) {
		t.Fatalf("expected ErrThroughputBusy for concurrent trigger, got %v", busyErr)
	}
}

func TestValidateRedirectPolicy(t *testing.T) {
	origURL, _ := url.Parse("https://speed.example.corp/dl")
	sameHostHTTPS, _ := url.Parse("https://speed.example.corp/dl2")
	httpDowngrade, _ := url.Parse("http://speed.example.corp/dl2")
	crossHostHTTPS, _ := url.Parse("https://other.example.com/dl2")

	via := []*http.Request{{URL: origURL}}

	if err := ValidateRedirect(&http.Request{URL: sameHostHTTPS}, via, false, 3); err != nil {
		t.Fatalf("expected same-host https redirect allowed: %v", err)
	}
	if err := ValidateRedirect(&http.Request{URL: httpDowngrade}, via, true, 3); err == nil {
		t.Fatalf("expected http downgrade rejected")
	}
	if err := ValidateRedirect(&http.Request{URL: crossHostHTTPS}, via, false, 3); err == nil {
		t.Fatalf("expected cross-host redirect rejected by default")
	}
	if err := ValidateRedirect(&http.Request{URL: crossHostHTTPS}, via, true, 3); err != nil {
		t.Fatalf("expected cross-host allowed when opted in: %v", err)
	}
}

type fakeAdapterReader struct {
	info AdapterInfo
}

func (f fakeAdapterReader) ReadActive(_ context.Context) (AdapterInfo, error) { return f.info, nil }

type fakeWiFiReader struct {
	info *WiFiInfo
}

func (f fakeWiFiReader) ReadCurrent(_ context.Context) (*WiFiInfo, error) { return f.info, nil }

func TestAdapterProbePrivacyHashing(t *testing.T) {
	ap := NewAdapterProbe(
		fakeAdapterReader{info: AdapterInfo{
			InterfaceID: "{1234-GUID-SECRET}",
			Media:       domain.MediaTypeWiFi,
			Operational: true,
			VPNState:    domain.VPNStateDisconnected,
		}},
		fakeWiFiReader{info: &WiFiInfo{
			SSID:          "CorpSecretWiFi",
			BSSID:         "aa:bb:cc:dd:ee:ff",
			PHYType:       "he",
			SignalQuality: 80,
			RxRateKbps:    866000,
			TxRateKbps:    866000,
		}},
		config.PrivacyConfig{
			PersistSSID:            false,
			PersistBSSID:           false,
			StableHashNetworkNames: true,
		},
		[]byte("local-random-salt"),
		RealClock{},
	)

	obs, err := ap.Run(context.Background())
	if err != nil || len(obs) != 1 || obs[0].Adapter == nil {
		t.Fatalf("unexpected adapter result: obs=%+v err=%v", obs, err)
	}
	ad := obs[0].Adapter
	if ad.NetworkHash == "CorpSecretWiFi" || ad.NetworkHash == "" {
		t.Fatalf("expected hashed network name, got %q", ad.NetworkHash)
	}
	if ad.InterfaceHash == "{1234-GUID-SECRET}" || ad.InterfaceLabel != "wifi0" {
		t.Fatalf("unexpected interface hash/label: hash=%q label=%q", ad.InterfaceHash, ad.InterfaceLabel)
	}
	if ad.SignalQuality == nil || *ad.SignalQuality != 80 || ad.EstimatedRSSIDBm == nil || *ad.EstimatedRSSIDBm != -60 {
		t.Fatalf("unexpected signal/rssi: sig=%v rssi=%v", ad.SignalQuality, ad.EstimatedRSSIDBm)
	}
}
