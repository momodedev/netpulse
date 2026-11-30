package probe

import (
	"context"
	"errors"
	"fmt"

	"github.com/netpulse/netpulse-win/internal/config"
	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	kbpsToBpsMultiplier uint64 = 1000
)

// AdapterProbe combines OS adapter/VPN telemetry with Native Wi-Fi metrics and
// applies privacy hashing before emitting an ObservationAdapter.
type AdapterProbe struct {
	adapterReader AdapterReader
	wifiReader    WiFiReader
	privacy       config.PrivacyConfig
	salt          []byte
	clock         Clock
}

// NewAdapterProbe constructs an AdapterProbe.
func NewAdapterProbe(adapterReader AdapterReader, wifiReader WiFiReader, privacy config.PrivacyConfig, salt []byte, clock Clock) *AdapterProbe {
	if clock == nil {
		clock = RealClock{}
	}
	return &AdapterProbe{
		adapterReader: adapterReader,
		wifiReader:    wifiReader,
		privacy:       privacy,
		salt:          salt,
		clock:         clock,
	}
}

// Name returns the probe family identifier.
func (p *AdapterProbe) Name() string {
	return NameAdapter
}

// Run collects active adapter, Wi-Fi, and VPN state with privacy filtering applied.
func (p *AdapterProbe) Run(ctx context.Context) ([]domain.Observation, error) {
	if p.adapterReader == nil {
		return nil, nil
	}
	info, err := p.adapterReader.ReadActive(ctx)
	if err != nil {
		return nil, err
	}

	snap := domain.AdapterSnapshot{
		ObservedAt:     p.clock.Now(),
		InterfaceHash:  domain.StableHash(p.salt, info.InterfaceID),
		InterfaceLabel: boundedInterfaceLabel(info.Media),
		Media:          info.Media,
		Operational:    info.Operational,
		RxBps:          info.RxBps,
		TxBps:          info.TxBps,
		VPNState:       info.VPNState,
		Metered:        info.Metered,
		BytesIn:        info.BytesIn,
		BytesOut:       info.BytesOut,
		ErrorsIn:       info.ErrorsIn,
		ErrorsOut:      info.ErrorsOut,
	}
	if snap.VPNState == "" {
		snap.VPNState = domain.VPNStateUnknown
	}
	if p.privacy.StableHashNetworkNames && info.NetworkID != "" {
		snap.NetworkHash = domain.StableHash(p.salt, info.NetworkID)
	}

	if p.wifiReader != nil && info.Media == domain.MediaTypeWiFi {
		wifi, werr := p.wifiReader.ReadCurrent(ctx)
		if werr != nil && !errors.Is(werr, ErrWiFiUnavailable) {
			return []domain.Observation{{
				Kind:      domain.ObservationAdapter,
				ProbeName: NameAdapter,
				Adapter:   &snap,
			}}, werr
		}
		if wifi != nil {
			sig := wifi.SignalQuality
			rssi := domain.EstimateRSSIFromSignalQuality(sig)
			snap.SignalQuality = &sig
			snap.EstimatedRSSIDBm = &rssi
			snap.PHYType = wifi.PHYType
			if snap.RxBps == 0 && wifi.RxRateKbps > 0 {
				snap.RxBps = uint64(wifi.RxRateKbps) * kbpsToBpsMultiplier
			}
			if snap.TxBps == 0 && wifi.TxRateKbps > 0 {
				snap.TxBps = uint64(wifi.TxRateKbps) * kbpsToBpsMultiplier
			}
			if wifi.SSID != "" {
				if p.privacy.StableHashNetworkNames {
					snap.NetworkHash = domain.StableHash(p.salt, wifi.SSID)
				} else if p.privacy.PersistSSID {
					snap.NetworkHash = wifi.SSID
				}
			}
			if p.privacy.PersistBSSID && wifi.BSSID != "" && p.privacy.StableHashNetworkNames {
				snap.NetworkHash = domain.StableHash(p.salt, fmt.Sprintf("%s|%s", wifi.SSID, wifi.BSSID))
			}
		}
	}

	return []domain.Observation{{
		Kind:      domain.ObservationAdapter,
		ProbeName: NameAdapter,
		Adapter:   &snap,
	}}, nil
}

// boundedInterfaceLabel maps media types to a small fixed Prometheus label set.
// Interface GUIDs, SSIDs, BSSIDs, and IPs are never placed into metric labels.
func boundedInterfaceLabel(media domain.MediaType) string {
	switch media {
	case domain.MediaTypeWiFi:
		return "wifi0"
	case domain.MediaTypeEthernet:
		return "eth0"
	case domain.MediaTypeCellular:
		return "cell0"
	case domain.MediaTypeTunnel:
		return "tun0"
	default:
		return "other0"
	}
}
