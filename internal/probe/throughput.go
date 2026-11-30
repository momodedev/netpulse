package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	throughputChunkBytes = 32 * 1024
	httpsScheme          = "https"
	octetStreamMime      = "application/octet-stream"
)

// MeteredChecker reports whether the host is currently on a metered network.
type MeteredChecker func() bool

// ThroughputProbe performs bounded, HTTPS-only controlled download/upload tests
// guarded by a process-wide semaphore of size 1.
type ThroughputProbe struct {
	cfg       config.ThroughputProbeConfig
	clock     Clock
	client    *http.Client
	isMetered MeteredChecker
	sem       chan struct{}
}

// NewThroughputProbe creates a ThroughputProbe configured with HTTPS redirect validation
// and optional custom enterprise CA trust roots.
func NewThroughputProbe(cfg config.ThroughputProbeConfig, clock Clock, isMetered MeteredChecker) (*ThroughputProbe, error) {
	if clock == nil {
		clock = RealClock{}
	}
	tlsCfg, err := buildTLSConfig(cfg.CABundlePath)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		TLSClientConfig:    tlsCfg,
		DisableCompression: true,
		Proxy:              http.ProxyFromEnvironment,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout.Std(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return ValidateRedirect(req, via, cfg.AllowCrossHostRedirect, config.DefaultThroughputMaxRedirects)
		},
	}
	return &ThroughputProbe{
		cfg:       cfg,
		clock:     clock,
		client:    client,
		isMetered: isMetered,
		sem:       make(chan struct{}, 1),
	}, nil
}

// WithHTTPClient allows injecting a test HTTP client (e.g. httptest.NewTLSServer client).
func (p *ThroughputProbe) WithHTTPClient(c *http.Client) *ThroughputProbe {
	if c != nil {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return ValidateRedirect(req, via, p.cfg.AllowCrossHostRedirect, config.DefaultThroughputMaxRedirects)
		}
		p.client = c
	}
	return p
}

// ValidateRedirect enforces HTTPS-only redirects, redirect cap, and same-host policy by default.
func ValidateRedirect(req *http.Request, via []*http.Request, allowCrossHost bool, maxRedirects int) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("redirect limit (%d) exceeded", maxRedirects)
	}
	if !strings.EqualFold(req.URL.Scheme, httpsScheme) {
		return fmt.Errorf("redirect to non-https scheme %q rejected", req.URL.Scheme)
	}
	if !allowCrossHost && len(via) > 0 {
		origHost := strings.ToLower(via[0].URL.Host)
		nextHost := strings.ToLower(req.URL.Host)
		if origHost != nextHost {
			return fmt.Errorf("cross-host redirect from %q to %q rejected", origHost, nextHost)
		}
	}
	return nil
}

// Name returns the probe family identifier.
func (p *ThroughputProbe) Name() string {
	return NameThroughput
}

// Run executes scheduled throughput tests if enabled, non-metered, and no other run is active.
func (p *ThroughputProbe) Run(ctx context.Context) ([]domain.Observation, error) {
	if !p.cfg.Enabled {
		return nil, nil
	}
	if p.isMetered != nil && p.isMetered() {
		return nil, nil
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		// Another run is already active; skip scheduled run without overlapping.
		return nil, nil
	}
	return p.execute(ctx)
}

// TriggerOnce executes an on-demand throughput test, returning ErrThroughputDisabled
// or ErrThroughputBusy if unavailable or already running.
func (p *ThroughputProbe) TriggerOnce(ctx context.Context) ([]domain.Observation, error) {
	if !p.cfg.Enabled {
		return nil, domain.ErrThroughputDisabled
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		return nil, domain.ErrThroughputBusy
	}
	return p.execute(ctx)
}

func (p *ThroughputProbe) execute(ctx context.Context) ([]domain.Observation, error) {
	runCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout.Std())
	defer cancel()

	observations := make([]domain.Observation, 0, 2)
	if p.cfg.DownloadURL != "" {
		if obs, ok := p.runDownload(runCtx, p.cfg.DownloadURL); ok {
			observations = append(observations, obs)
		}
	}
	if p.cfg.UploadURL != "" {
		if obs, ok := p.runUpload(runCtx, p.cfg.UploadURL); ok {
			observations = append(observations, obs)
		}
	}
	return observations, nil
}

func (p *ThroughputProbe) runDownload(ctx context.Context, rawURL string) (domain.Observation, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, httpsScheme) {
		return domain.Observation{}, false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return domain.Observation{}, false
	}

	headerStart := p.clock.Now()
	resp, err := p.client.Do(req)
	headerDur := p.clock.Now().Sub(headerStart)
	if err != nil {
		return p.failedObservation(domain.DirectionDownload, classifyHTTPError(ctx, err)), true
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, throughputChunkBytes))
		return p.failedObservation(domain.DirectionDownload, domain.ErrorClassHTTPError), true
	}

	limited := io.LimitReader(resp.Body, p.cfg.MaxBytes)

	// Separate warm-up phase from measured phase when configured.
	var warmupBytes int64
	var warmupDur time.Duration
	if p.cfg.WarmupBytes > 0 && p.cfg.WarmupBytes < p.cfg.MaxBytes {
		wStart := p.clock.Now()
		warmupBytes, _ = io.CopyN(io.Discard, limited, p.cfg.WarmupBytes)
		warmupDur = p.clock.Now().Sub(wStart)
	}

	measureStart := p.clock.Now()
	measuredBytes, copyErr := io.Copy(io.Discard, limited)
	measuredDur := p.clock.Now().Sub(measureStart)

	if copyErr != nil && !errors.Is(copyErr, io.EOF) && !errors.Is(copyErr, context.DeadlineExceeded) {
		return p.failedObservation(domain.DirectionDownload, classifyHTTPError(ctx, copyErr)), true
	}
	// Report no result if fewer than configured minimum bytes transferred.
	if measuredBytes < p.cfg.MinBytes || measuredDur <= 0 {
		return domain.Observation{}, false
	}

	mbps := domain.ComputeThroughputMbps(measuredBytes, measuredDur)
	sample := domain.Sample{
		ObservedAt: p.clock.Now(),
		Kind:       domain.SampleKindThroughput,
		TargetID:   string(domain.DirectionDownload),
		Value:      mbps,
		DurationNs: measuredDur.Nanoseconds(),
		Unit:       domain.UnitMbps,
		Success:    true,
		ErrorClass: domain.ErrorClassNone,
		Metadata: map[string]string{
			domain.MetaKeyDirection:   string(domain.DirectionDownload),
			domain.MetaKeyBytes:       strconv.FormatInt(measuredBytes, 10),
			domain.MetaKeyWarmupBytes: strconv.FormatInt(warmupBytes, 10),
			domain.MetaKeyWarmupNs:    strconv.FormatInt(warmupDur.Nanoseconds(), 10),
			domain.MetaKeyHeaderNs:    strconv.FormatInt(headerDur.Nanoseconds(), 10),
		},
	}
	return domain.Observation{
		Kind:      domain.ObservationSample,
		ProbeName: NameThroughput,
		Sample:    &sample,
	}, true
}

func (p *ThroughputProbe) runUpload(ctx context.Context, rawURL string) (domain.Observation, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, httpsScheme) {
		return domain.Observation{}, false
	}

	gen := &patternReader{remaining: p.cfg.MaxBytes}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), gen)
	if err != nil {
		return domain.Observation{}, false
	}
	req.Header.Set("Content-Type", octetStreamMime)
	req.ContentLength = p.cfg.MaxBytes

	start := p.clock.Now()
	resp, err := p.client.Do(req)
	elapsed := p.clock.Now().Sub(start)
	if err != nil {
		return p.failedObservation(domain.DirectionUpload, classifyHTTPError(ctx, err)), true
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, throughputChunkBytes))

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return p.failedObservation(domain.DirectionUpload, domain.ErrorClassHTTPError), true
	}

	sent := gen.written
	if sent < p.cfg.MinBytes || elapsed <= 0 {
		return domain.Observation{}, false
	}

	mbps := domain.ComputeThroughputMbps(sent, elapsed)
	sample := domain.Sample{
		ObservedAt: p.clock.Now(),
		Kind:       domain.SampleKindThroughput,
		TargetID:   string(domain.DirectionUpload),
		Value:      mbps,
		DurationNs: elapsed.Nanoseconds(),
		Unit:       domain.UnitMbps,
		Success:    true,
		ErrorClass: domain.ErrorClassNone,
		Metadata: map[string]string{
			domain.MetaKeyDirection: string(domain.DirectionUpload),
			domain.MetaKeyBytes:     strconv.FormatInt(sent, 10),
		},
	}
	return domain.Observation{
		Kind:      domain.ObservationSample,
		ProbeName: NameThroughput,
		Sample:    &sample,
	}, true
}

func (p *ThroughputProbe) failedObservation(dir domain.ThroughputDirection, errClass domain.ErrorClass) domain.Observation {
	sample := domain.Sample{
		ObservedAt: p.clock.Now(),
		Kind:       domain.SampleKindThroughput,
		TargetID:   string(dir),
		Unit:       domain.UnitMbps,
		Success:    false,
		ErrorClass: errClass,
		Metadata: map[string]string{
			domain.MetaKeyDirection: string(dir),
		},
	}
	return domain.Observation{
		Kind:      domain.ObservationSample,
		ProbeName: NameThroughput,
		Sample:    &sample,
	}
}

// patternReader generates bounded in-memory payload chunks without touching local files.
type patternReader struct {
	remaining int64
	written   int64
}

func (r *patternReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = byte((r.written + int64(i)) & 0xff)
	}
	r.remaining -= int64(n)
	r.written += int64(n)
	return n, nil
}

func buildTLSConfig(caBundlePath string) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(caBundlePath) == "" {
		return tlsCfg, nil
	}
	pemBytes, err := os.ReadFile(filepath.Clean(caBundlePath))
	if err != nil {
		return nil, fmt.Errorf("%w: read ca bundle: %v", domain.ErrConfigInvalid, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%w: no valid certificates in ca bundle", domain.ErrConfigInvalid)
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}

func classifyHTTPError(ctx context.Context, err error) domain.ErrorClass {
	if err == nil {
		return domain.ErrorClassNone
	}
	var certErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) {
		return domain.ErrorClassTLSError
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate") {
		return domain.ErrorClassTLSError
	}
	return classifyNetError(ctx, err, false)
}
