package probe

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

// DNSLookupFunc matches net.Resolver.LookupIPAddr for easy testing.
type DNSLookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// DNSProbe measures DNS lookup latency rotating through configured names without
// generating synthetic random hostnames.
type DNSProbe struct {
	cfg        config.DNSProbeConfig
	clock      Clock
	resolverID string
	lookup     DNSLookupFunc
	index      atomic.Uint64
}

// NewDNSProbe constructs a DNSProbe. When cfg.Resolver is set, a dedicated net.Resolver
// with PreferGo=true and custom Dial is used; otherwise the OS-configured resolver is measured.
func NewDNSProbe(cfg config.DNSProbeConfig, clock Clock) *DNSProbe {
	if clock == nil {
		clock = RealClock{}
	}
	resolverID := cfg.ResolverID
	if resolverID == "" {
		if cfg.Resolver != "" {
			resolverID = "custom"
		} else {
			resolverID = config.DefaultSystemResolverID
		}
	}

	var res *net.Resolver
	if cfg.Resolver != "" {
		dialer := &net.Dialer{Timeout: cfg.Timeout.Std()}
		targetResolver := cfg.Resolver
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, targetResolver)
			},
		}
	} else {
		res = net.DefaultResolver
	}

	return &DNSProbe{
		cfg:        cfg,
		clock:      clock,
		resolverID: resolverID,
		lookup:     res.LookupIPAddr,
	}
}

// WithLookupFunc overrides the DNS lookup implementation (for unit tests).
func (p *DNSProbe) WithLookupFunc(fn DNSLookupFunc) *DNSProbe {
	p.lookup = fn
	return p
}

// Name returns the probe family identifier.
func (p *DNSProbe) Name() string {
	return NameDNS
}

// Run resolves the next configured hostname in round-robin order under the configured deadline.
func (p *DNSProbe) Run(ctx context.Context) ([]domain.Observation, error) {
	if len(p.cfg.Names) == 0 {
		return nil, nil
	}
	idx := p.index.Add(1) - 1
	name := p.cfg.Names[int(idx)%len(p.cfg.Names)]

	probeCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout.Std())
	defer cancel()

	start := p.clock.Now()
	addrs, err := p.lookup(probeCtx, name)
	elapsed := p.clock.Now().Sub(start)

	meta := map[string]string{
		domain.MetaKeyResolverID:  p.resolverID,
		domain.MetaKeyQueryName:   name,
		domain.MetaKeyAnswerCount: strconv.Itoa(len(addrs)),
	}

	ns := elapsed.Nanoseconds()
	sample := domain.Sample{
		ObservedAt: p.clock.Now(),
		Kind:       domain.SampleKindDNS,
		TargetID:   p.resolverID,
		Unit:       domain.UnitMilliseconds,
		Metadata:   meta,
	}

	if err != nil {
		sample.Success = false
		sample.ErrorClass = classifyNetError(probeCtx, err, true)
	} else {
		sample.Success = true
		sample.DurationNs = ns
		sample.Value = domain.DurationToMs(ns)
		sample.ErrorClass = domain.ErrorClassNone
	}

	return []domain.Observation{{
		Kind:      domain.ObservationSample,
		ProbeName: NameDNS,
		Sample:    &sample,
	}}, nil
}
