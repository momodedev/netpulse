package probe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	tcpNetworkName = "tcp"
)

// RTTProbe collects TCP and optional ICMP latency and loss observations.
type RTTProbe struct {
	cfg      config.RTTProbeConfig
	clock    Clock
	dialer   *net.Dialer
	resolver *net.Resolver
	icmp     ICMPEchoer
}

// NewRTTProbe constructs an RTTProbe using the supplied config, clock, and optional ICMP echoer.
func NewRTTProbe(cfg config.RTTProbeConfig, clock Clock, icmp ICMPEchoer) *RTTProbe {
	if clock == nil {
		clock = RealClock{}
	}
	return &RTTProbe{
		cfg:      cfg,
		clock:    clock,
		dialer:   &net.Dialer{Timeout: cfg.Timeout.Std()},
		resolver: net.DefaultResolver,
		icmp:     icmp,
	}
}

// Name returns the probe family identifier.
func (p *RTTProbe) Name() string {
	return NameRTT
}

// Run probes all configured RTT targets for cfg.SamplesPerRun iterations.
func (p *RTTProbe) Run(ctx context.Context) ([]domain.Observation, error) {
	samplesPerRun := p.cfg.SamplesPerRun
	if samplesPerRun <= 0 {
		samplesPerRun = 1
	}
	observations := make([]domain.Observation, 0, len(p.cfg.Targets)*samplesPerRun)

	for _, target := range p.cfg.Targets {
		for i := 0; i < samplesPerRun; i++ {
			if err := ctx.Err(); err != nil {
				return observations, err
			}
			switch target.Protocol {
			case domain.ProtocolTCP:
				obs := p.probeTCP(ctx, target)
				observations = append(observations, obs)
			case domain.ProtocolICMP:
				obs := p.probeICMP(ctx, target)
				observations = append(observations, obs...)
			}
		}
	}
	return observations, nil
}

func (p *RTTProbe) probeTCP(ctx context.Context, target config.RTTTarget) domain.Observation {
	timeout := p.cfg.Timeout.Std()
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	meta := map[string]string{
		domain.MetaKeyProtocol:   string(domain.ProtocolTCP),
		domain.MetaKeyTargetHost: target.Host,
	}
	if target.Corporate {
		meta[domain.MetaKeyCorporateTarget] = "true"
	}

	// Resolve host separately so DNS latency is not silently conflated with TCP connect RTT.
	dialHost := target.Host
	if net.ParseIP(target.Host) == nil {
		ips, err := p.resolver.LookupIPAddr(probeCtx, target.Host)
		if err != nil || len(ips) == 0 {
			errClass := classifyNetError(probeCtx, err, true)
			sample := domain.Sample{
				ObservedAt: p.clock.Now(),
				Kind:       domain.SampleKindRTT,
				TargetID:   target.ID,
				Protocol:   domain.ProtocolTCP,
				Unit:       domain.UnitMilliseconds,
				Success:    false,
				ErrorClass: errClass,
				Metadata:   meta,
			}
			return domain.Observation{
				Kind:      domain.ObservationSample,
				ProbeName: NameRTT,
				Sample:    &sample,
			}
		}
		dialHost = ips[0].IP.String()
		meta[domain.MetaKeyResolvedIP] = dialHost
	} else {
		meta[domain.MetaKeyResolvedIP] = dialHost
	}

	addr := net.JoinHostPort(dialHost, strconv.Itoa(target.Port))
	start := p.clock.Now()
	conn, err := p.dialer.DialContext(probeCtx, tcpNetworkName, addr)
	elapsed := p.clock.Now().Sub(start)

	if err != nil {
		sample := domain.Sample{
			ObservedAt: p.clock.Now(),
			Kind:       domain.SampleKindRTT,
			TargetID:   target.ID,
			Protocol:   domain.ProtocolTCP,
			Unit:       domain.UnitMilliseconds,
			Success:    false,
			ErrorClass: classifyNetError(probeCtx, err, false),
			Metadata:   meta,
		}
		return domain.Observation{
			Kind:      domain.ObservationSample,
			ProbeName: NameRTT,
			Sample:    &sample,
		}
	}
	_ = conn.Close()

	ns := elapsed.Nanoseconds()
	sample := domain.Sample{
		ObservedAt: p.clock.Now(),
		Kind:       domain.SampleKindRTT,
		TargetID:   target.ID,
		Protocol:   domain.ProtocolTCP,
		Value:      domain.DurationToMs(ns),
		DurationNs: ns,
		Unit:       domain.UnitMilliseconds,
		Success:    true,
		ErrorClass: domain.ErrorClassNone,
		Metadata:   meta,
	}
	return domain.Observation{
		Kind:      domain.ObservationSample,
		ProbeName: NameRTT,
		Sample:    &sample,
	}
}

func (p *RTTProbe) probeICMP(ctx context.Context, target config.RTTTarget) []domain.Observation {
	now := p.clock.Now()
	meta := map[string]string{
		domain.MetaKeyProtocol:   string(domain.ProtocolICMP),
		domain.MetaKeyTargetHost: target.Host,
	}
	if target.Corporate {
		meta[domain.MetaKeyCorporateTarget] = "true"
	}

	if p.icmp == nil {
		return p.handleICMPUnavailable(now, target, meta, "icmp echoer not configured")
	}

	probeCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout.Std())
	defer cancel()

	res, err := p.icmp.Ping(probeCtx, target.Host, p.cfg.Timeout.Std())
	if err != nil {
		if errors.Is(err, ErrICMPUnavailable) {
			return p.handleICMPUnavailable(now, target, meta, err.Error())
		}
		if target.Optional && res.ErrorClass == domain.ErrorClassICMPUnavailable {
			return p.handleICMPUnavailable(now, target, meta, err.Error())
		}
	}

	if res.ResolvedIP != "" {
		meta[domain.MetaKeyResolvedIP] = res.ResolvedIP
	}

	if !res.Success && target.Optional && res.ErrorClass == domain.ErrorClassICMPUnavailable {
		return p.handleICMPUnavailable(now, target, meta, "icmp blocked or unavailable")
	}

	ns := res.RTT.Nanoseconds()
	sample := domain.Sample{
		ObservedAt: p.clock.Now(),
		Kind:       domain.SampleKindRTT,
		TargetID:   target.ID,
		Protocol:   domain.ProtocolICMP,
		Unit:       domain.UnitMilliseconds,
		Success:    res.Success,
		ErrorClass: res.ErrorClass,
		Metadata:   meta,
	}
	if res.Success {
		sample.DurationNs = ns
		sample.Value = domain.DurationToMs(ns)
		sample.ErrorClass = domain.ErrorClassNone
	} else if sample.ErrorClass == domain.ErrorClassNone {
		sample.ErrorClass = domain.ErrorClassOther
	}

	return []domain.Observation{{
		Kind:      domain.ObservationSample,
		ProbeName: NameRTT,
		Sample:    &sample,
	}}
}

func (p *RTTProbe) handleICMPUnavailable(now time.Time, target config.RTTTarget, meta map[string]string, reason string) []domain.Observation {
	// For optional ICMP targets, emit an availability event rather than reporting path down.
	if target.Optional {
		ev := domain.Event{
			OccurredAt: now,
			Type:       domain.EventICMPUnavailable,
			Severity:   domain.SeverityInfo,
			SubjectID:  target.ID,
			Details: map[string]string{
				"reason": reason,
			},
		}
		return []domain.Observation{{
			Kind:      domain.ObservationEvent,
			ProbeName: NameRTT,
			Priority:  true,
			Event:     &ev,
		}}
	}

	sample := domain.Sample{
		ObservedAt: now,
		Kind:       domain.SampleKindRTT,
		TargetID:   target.ID,
		Protocol:   domain.ProtocolICMP,
		Unit:       domain.UnitMilliseconds,
		Success:    false,
		ErrorClass: domain.ErrorClassICMPUnavailable,
		Metadata:   meta,
	}
	return []domain.Observation{{
		Kind:      domain.ObservationSample,
		ProbeName: NameRTT,
		Sample:    &sample,
	}}
}

func classifyNetError(ctx context.Context, err error, isDNS bool) domain.ErrorClass {
	if err == nil {
		return domain.ErrorClassNone
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return domain.ErrorClassCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return domain.ErrorClassTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return domain.ErrorClassTimeout
	}
	if isDNS {
		return domain.ErrorClassDNSError
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return domain.ErrorClassTimeout
		}
		return domain.ErrorClassDNSError
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return domain.ErrorClassRefused
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "refused") {
		return domain.ErrorClassRefused
	}
	if strings.Contains(msg, "unreachable") || strings.Contains(msg, "no route") {
		return domain.ErrorClassUnreachable
	}
	return domain.ErrorClassOther
}
