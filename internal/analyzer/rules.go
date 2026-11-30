package analyzer

import (
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

// Approved deterministic suggestion IDs mapped to actionable, non-automated user advice.
const (
	SugIDNoActionNeeded      = "no_action_needed"
	SugIDWaitForData         = "wait_for_data"
	SugIDUseEthernet         = "use_ethernet"
	SugIDMoveCloserAP        = "move_closer_ap"
	SugIDCheckWiFiBand       = "check_wifi_band"
	SugIDCheckDNSResolver    = "check_dns_resolver"
	SugIDVerifyVPNDNS        = "verify_vpn_dns"
	SugIDReconnectVPN        = "reconnect_vpn"
	SugIDReportCorpPath      = "report_corp_path"
	SugIDCheckLocalCongest   = "check_local_congestion"
	SugIDReportISPOrUpstream = "report_isp_or_upstream"
	SugIDCheckBandwidthUsage = "check_bandwidth_usage"
	SugIDCollectMoreContext  = "collect_more_context"
)

// SuggestionCatalog defines all approved suggestion texts indexed by stable SuggestionID.
var SuggestionCatalog = map[string]string{
	SugIDNoActionNeeded:      "No action needed; network latency, loss, and DNS response times are within configured thresholds.",
	SugIDWaitForData:         "Wait a few minutes for probes to accumulate sufficient samples, and verify the NetPulse service is running.",
	SugIDUseEthernet:         "Use Ethernet for latency-sensitive calls or meetings when available.",
	SugIDMoveCloserAP:        "Move closer to the Wi-Fi access point or reduce physical obstructions.",
	SugIDCheckWiFiBand:       "Prefer a 5 GHz or 6 GHz Wi-Fi band if the current access point is congested.",
	SugIDCheckDNSResolver:    "Check DNS resolver reachability or switch networks if name resolution remains slow.",
	SugIDVerifyVPNDNS:        "Verify corporate VPN DNS settings with IT support if internal names fail or resolve slowly.",
	SugIDReconnectVPN:        "Try disconnecting and reconnecting your VPN session, or select a closer VPN gateway.",
	SugIDReportCorpPath:      "Share this diagnostic report with IT support; degradation appears isolated to corporate targets or VPN path.",
	SugIDCheckLocalCongest:   "Check whether heavy local uploads, cloud backups, or video streams are saturating the connection.",
	SugIDReportISPOrUpstream: "If packet loss or latency spikes persist across Ethernet, report the issue to your ISP or network operations team.",
	SugIDCheckBandwidthUsage: "Check for concurrent large downloads or remote endpoint throttling affecting transfer speed.",
	SugIDCollectMoreContext:  "Evidence points to multiple factors; re-run analysis after testing on Ethernet or toggling VPN.",
}

// Confidence calculation constants (documented deterministic formula based on coverage & agreement).
const (
	confidenceMin               = 0.15
	confidenceMax               = 0.98
	confidenceBaseCoverageRatio = 0.50
	confidenceAgreementWeight   = 0.45
	confidenceConflictPenalty   = 0.25
	confidenceUnknownCap        = 0.35
)

// EvaluateRules executes the deterministic rule engine over an immutable DiagnosticSnapshot.
// Numerical facts, status, likely cause, confidence, and findings are strictly deterministic.
func EvaluateRules(snap DiagnosticSnapshot, cfg config.Config, now time.Time) domain.Report {
	th := cfg.Analysis.Thresholds
	findings := make([]domain.Finding, 0)

	// Rule 1: Insufficient coverage or stale probes => mandatory unknown status.
	insufficientCoverage := snap.DataQuality.Attempts == 0 || snap.DataQuality.CoverageRatio < cfg.Analysis.MinCoverageRatio
	if insufficientCoverage {
		findings = append(findings, domain.Finding{
			Code:       domain.FindingCoverageLow,
			Value:      roundTo(snap.DataQuality.CoverageRatio, 3),
			Unit:       domain.UnitRatio,
			Threshold:  cfg.Analysis.MinCoverageRatio,
			Subject:    "window",
			ObservedAt: snap.Window.End,
		})
	}
	if snap.DataQuality.Stale {
		findings = append(findings, domain.Finding{
			Code:       domain.FindingProbesStale,
			Value:      1,
			Unit:       domain.UnitRatio,
			Threshold:  0,
			Subject:    "probes",
			ObservedAt: snap.LatestSampleTime,
		})
	}
	if insufficientCoverage || snap.DataQuality.Stale {
		conf := roundTo(clamp(snap.DataQuality.CoverageRatio*confidenceUnknownCap, confidenceMin, confidenceUnknownCap), 2)
		sugIDs := []string{SugIDWaitForData}
		return domain.Report{
			ID:            uuid.NewString(),
			CreatedAt:     now.UTC(),
			Window:        snap.Window,
			Status:        domain.StatusUnknown,
			LikelyCause:   domain.CauseInsufficientData,
			Confidence:    conf,
			Summary:       "Insufficient recent telemetry to determine network health reliably.",
			Findings:      findings,
			Suggestions:   resolveSuggestions(sugIDs),
			SuggestionIDs: sugIDs,
			DataQuality:   snap.DataQuality,
			GeneratedBy:   domain.GeneratedByRules,
		}
	}

	// Evaluate per-target RTT, jitter, and packet loss in deterministic sorted target order.
	targetIDs := make([]string, 0, len(snap.RTTByTarget))
	for id := range snap.RTTByTarget {
		targetIDs = append(targetIDs, id)
	}
	sort.Strings(targetIDs)

	var (
		hasUnstable        bool
		hasDegraded        bool
		anyRTTDegraded     bool
		corpRTTDegraded    bool
		nonCorpRTTDegraded bool
		hasCorpTargets     bool
		hasNonCorpTargets  bool
		dnsDegraded        bool
		wifiWeakOrFalling  bool
		throughputDegraded bool
		linkRateHealthy    bool
	)

	for _, id := range targetIDs {
		st := snap.RTTByTarget[id]
		isCorp := snap.CorporateTargets[id]
		if isCorp {
			hasCorpTargets = true
		} else {
			hasNonCorpTargets = true
		}
		targetDegraded := false

		if st.P95Ms != nil {
			p95 := roundTo(*st.P95Ms, 2)
			if p95 >= th.UnstableRTTP95Ms {
				hasUnstable = true
				targetDegraded = true
				findings = append(findings, domain.Finding{
					Code:       domain.FindingRTTP95Unstable,
					Value:      p95,
					Unit:       domain.UnitMilliseconds,
					Threshold:  th.UnstableRTTP95Ms,
					Subject:    id,
					ObservedAt: st.LatestObsTime,
				})
			} else if p95 >= th.DegradedRTTP95Ms {
				hasDegraded = true
				targetDegraded = true
				findings = append(findings, domain.Finding{
					Code:       domain.FindingRTTP95High,
					Value:      p95,
					Unit:       domain.UnitMilliseconds,
					Threshold:  th.DegradedRTTP95Ms,
					Subject:    id,
					ObservedAt: st.LatestObsTime,
				})
			}
		}

		if st.JitterMs != nil {
			j := roundTo(*st.JitterMs, 2)
			if j >= th.UnstableJitterMs {
				hasUnstable = true
				targetDegraded = true
				findings = append(findings, domain.Finding{
					Code:       domain.FindingJitterUnstable,
					Value:      j,
					Unit:       domain.UnitMilliseconds,
					Threshold:  th.UnstableJitterMs,
					Subject:    id,
					ObservedAt: st.LatestObsTime,
				})
			} else if j >= th.DegradedJitterMs {
				hasDegraded = true
				targetDegraded = true
				findings = append(findings, domain.Finding{
					Code:       domain.FindingJitterHigh,
					Value:      j,
					Unit:       domain.UnitMilliseconds,
					Threshold:  th.DegradedJitterMs,
					Subject:    id,
					ObservedAt: st.LatestObsTime,
				})
			}
		}

		if st.LossRatio != nil {
			lr := roundTo(*st.LossRatio, 4)
			if lr >= th.UnstableLossRatio {
				hasUnstable = true
				targetDegraded = true
				findings = append(findings, domain.Finding{
					Code:       domain.FindingPacketLossUnstable,
					Value:      lr,
					Unit:       domain.UnitRatio,
					Threshold:  th.UnstableLossRatio,
					Subject:    id,
					ObservedAt: st.LatestObsTime,
				})
			} else if lr >= th.DegradedLossRatio {
				hasDegraded = true
				targetDegraded = true
				findings = append(findings, domain.Finding{
					Code:       domain.FindingPacketLossHigh,
					Value:      lr,
					Unit:       domain.UnitRatio,
					Threshold:  th.DegradedLossRatio,
					Subject:    id,
					ObservedAt: st.LatestObsTime,
				})
			}
		}

		if targetDegraded {
			anyRTTDegraded = true
			if isCorp {
				corpRTTDegraded = true
			} else {
				nonCorpRTTDegraded = true
			}
		}
	}

	// DNS evaluation.
	if snap.DNS.P95Ms != nil && *snap.DNS.P95Ms >= th.DegradedDNSP95Ms {
		hasDegraded = true
		dnsDegraded = true
		findings = append(findings, domain.Finding{
			Code:       domain.FindingDNSP95High,
			Value:      roundTo(*snap.DNS.P95Ms, 2),
			Unit:       domain.UnitMilliseconds,
			Threshold:  th.DegradedDNSP95Ms,
			Subject:    "dns",
			ObservedAt: snap.DNS.LatestObs,
		})
	}
	if snap.DNS.FailureRatio != nil && *snap.DNS.FailureRatio >= th.DegradedDNSFailureRatio {
		hasDegraded = true
		dnsDegraded = true
		findings = append(findings, domain.Finding{
			Code:       domain.FindingDNSFailureRateHigh,
			Value:      roundTo(*snap.DNS.FailureRatio, 4),
			Unit:       domain.UnitRatio,
			Threshold:  th.DegradedDNSFailureRatio,
			Subject:    "dns",
			ObservedAt: snap.DNS.LatestObs,
		})
	}

	// Wi-Fi signal evaluation.
	if snap.Adapter.ActiveMedia == domain.MediaTypeWiFi {
		if snap.Adapter.SignalQualityMin != nil && *snap.Adapter.SignalQualityMin <= th.WeakWiFiSignalQuality {
			wifiWeakOrFalling = true
			findings = append(findings, domain.Finding{
				Code:       domain.FindingWiFiSignalWeak,
				Value:      float64(*snap.Adapter.SignalQualityMin),
				Unit:       domain.UnitPercent,
				Threshold:  float64(th.WeakWiFiSignalQuality),
				Subject:    "wifi",
				ObservedAt: snap.Window.End,
			})
		}
		if snap.Adapter.SignalQualityDrop >= th.FallingWiFiSignalDelta {
			wifiWeakOrFalling = true
			findings = append(findings, domain.Finding{
				Code:       domain.FindingWiFiSignalFalling,
				Value:      float64(snap.Adapter.SignalQualityDrop),
				Unit:       domain.UnitPercent,
				Threshold:  float64(th.FallingWiFiSignalDelta),
				Subject:    "wifi",
				ObservedAt: snap.Window.End,
			})
		}
		if snap.Adapter.WiFiRoamingCount > 0 {
			findings = append(findings, domain.Finding{
				Code:       domain.FindingWiFiRoamingDetected,
				Value:      float64(snap.Adapter.WiFiRoamingCount),
				Unit:       domain.UnitRatio,
				Threshold:  0,
				Subject:    "wifi",
				ObservedAt: snap.Window.End,
			})
		}
	}

	// Throughput evaluation.
	if snap.DownloadMbps != nil && *snap.DownloadMbps < th.LowThroughputMbps {
		hasDegraded = true
		throughputDegraded = true
		findings = append(findings, domain.Finding{
			Code:       domain.FindingThroughputLow,
			Value:      roundTo(*snap.DownloadMbps, 2),
			Unit:       domain.UnitMbps,
			Threshold:  th.LowThroughputMbps,
			Subject:    string(domain.DirectionDownload),
			ObservedAt: snap.Window.End,
		})
	}
	if snap.Adapter.LatestRxBps >= th.HealthyLinkRateBps || snap.Adapter.LatestTxBps >= th.HealthyLinkRateBps {
		linkRateHealthy = true
	}

	// Determine status (Rules 2 & 3).
	status := domain.StatusHealthy
	if hasUnstable {
		status = domain.StatusUnstable
	} else if hasDegraded {
		status = domain.StatusDegraded
	}

	if status == domain.StatusHealthy {
		conf := roundTo(clamp(confidenceBaseCoverageRatio*snap.DataQuality.CoverageRatio+confidenceAgreementWeight, confidenceMin, confidenceMax), 2)
		sugIDs := []string{SugIDNoActionNeeded}
		return domain.Report{
			ID:            uuid.NewString(),
			CreatedAt:     now.UTC(),
			Window:        snap.Window,
			Status:        domain.StatusHealthy,
			LikelyCause:   domain.CauseHealthy,
			Confidence:    conf,
			Summary:       "Network quality is healthy with latency, jitter, packet loss, and DNS within configured thresholds.",
			Findings:      findings,
			Suggestions:   resolveSuggestions(sugIDs),
			SuggestionIDs: sugIDs,
			DataQuality:   snap.DataQuality,
			GeneratedBy:   domain.GeneratedByRules,
		}
	}

	// Determine cause precedence (Rules 4-8).
	wifiEvidence := (wifiWeakOrFalling && (anyRTTDegraded || snap.Adapter.WiFiRoamingCount > 0)) ||
		(snap.Adapter.ActiveMedia == domain.MediaTypeWiFi && snap.Adapter.WiFiRoamingCount > 0 && anyRTTDegraded)

	dnsOnlyEvidence := dnsDegraded && !anyRTTDegraded

	corpIsolated := hasCorpTargets && hasNonCorpTargets && corpRTTDegraded && !nonCorpRTTDegraded
	vpnCorrelated := snap.Adapter.VPNTransitions > 0 && (anyRTTDegraded || dnsDegraded)
	if corpIsolated {
		findings = append(findings, domain.Finding{
			Code:       domain.FindingCorpTargetIsolated,
			Value:      1,
			Unit:       domain.UnitRatio,
			Threshold:  0,
			Subject:    "corporate",
			ObservedAt: snap.Window.End,
		})
	}
	if vpnCorrelated {
		findings = append(findings, domain.Finding{
			Code:       domain.FindingVPNTransitionCorr,
			Value:      float64(snap.Adapter.VPNTransitions),
			Unit:       domain.UnitRatio,
			Threshold:  0,
			Subject:    "vpn",
			ObservedAt: snap.Adapter.LatestVPNTransition,
		})
	}
	vpnCorpEvidence := vpnCorrelated || corpIsolated

	bandwidthEvidence := throughputDegraded && linkRateHealthy && !anyRTTDegraded

	// Count independent domain causes to detect conflicting evidence (Rule 8).
	causeSignals := 0
	if wifiEvidence {
		causeSignals++
	}
	if dnsOnlyEvidence {
		causeSignals++
	}
	if vpnCorpEvidence {
		causeSignals++
	}
	if bandwidthEvidence {
		causeSignals++
	}

	var (
		cause     domain.CauseCode
		agreement float64
		sugIDs    []string
		summary   string
	)

	switch {
	case causeSignals > 1 && wifiEvidence && vpnCorpEvidence && !corpIsolated:
		// Conflicting evidence between local Wi-Fi and VPN transition.
		cause = domain.CauseUndetermined
		agreement = 0.45
		sugIDs = []string{SugIDCollectMoreContext, SugIDUseEthernet, SugIDReconnectVPN}
		summary = "Network quality is degraded, with overlapping Wi-Fi and VPN signals making a single root cause undetermined."

	case wifiEvidence:
		cause = domain.CauseWiFiInstability
		agreement = 0.85
		if snap.Adapter.WiFiRoamingCount > 0 || snap.Adapter.SignalQualityDrop >= th.FallingWiFiSignalDelta {
			agreement = 0.92
		}
		sugIDs = []string{SugIDUseEthernet, SugIDMoveCloserAP, SugIDCheckWiFiBand}
		summary = "Latency or jitter degradation correlates with weak or unstable local Wi-Fi signal."

	case dnsOnlyEvidence && !vpnCorrelated:
		cause = domain.CauseDNSPath
		agreement = 0.88
		sugIDs = []string{SugIDCheckDNSResolver, SugIDVerifyVPNDNS}
		summary = "DNS resolution latency or failures are elevated while TCP path latency remains healthy."

	case vpnCorpEvidence:
		cause = domain.CauseVPNOrCorporatePath
		agreement = 0.86
		if corpIsolated && vpnCorrelated {
			agreement = 0.94
		}
		sugIDs = []string{SugIDReconnectVPN, SugIDReportCorpPath, SugIDVerifyVPNDNS}
		summary = "Network degradation correlates with a VPN transition or is isolated to corporate targets."

	case bandwidthEvidence:
		cause = domain.CauseRemoteOrBandwidth
		agreement = 0.82
		sugIDs = []string{SugIDCheckBandwidthUsage, SugIDCheckLocalCongest}
		summary = "Controlled throughput is below threshold despite a healthy local link rate and normal latency."

	case anyRTTDegraded:
		cause = domain.CauseLossOrLatencyInstability
		agreement = 0.80
		sugIDs = []string{SugIDCheckLocalCongest, SugIDUseEthernet, SugIDReportISPOrUpstream}
		summary = fmt.Sprintf("Network path shows %s latency, jitter, or packet loss without a clear local Wi-Fi or DNS-only signature.", status)

	default:
		cause = domain.CauseUndetermined
		agreement = 0.40
		sugIDs = []string{SugIDCollectMoreContext}
		summary = "Degraded telemetry was observed, but evidence does not uniquely isolate a single root cause."
	}

	conf := confidenceBaseCoverageRatio*snap.DataQuality.CoverageRatio + confidenceAgreementWeight*agreement
	if cause == domain.CauseUndetermined {
		conf -= confidenceConflictPenalty
	}
	conf = roundTo(clamp(conf, confidenceMin, confidenceMax), 2)

	return domain.Report{
		ID:            uuid.NewString(),
		CreatedAt:     now.UTC(),
		Window:        snap.Window,
		Status:        status,
		LikelyCause:   cause,
		Confidence:    conf,
		Summary:       summary,
		Findings:      findings,
		Suggestions:   resolveSuggestions(sugIDs),
		SuggestionIDs: sugIDs,
		DataQuality:   snap.DataQuality,
		GeneratedBy:   domain.GeneratedByRules,
	}
}

func resolveSuggestions(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if text, ok := SuggestionCatalog[id]; ok {
			out = append(out, text)
		}
	}
	return out
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
