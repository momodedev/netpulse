//go:build windows

package windowsprobe

import (
	"context"
	"fmt"
	"strings"
	"unsafe"

	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/probe"
	"golang.org/x/sys/windows"
)

const (
	procGetIfTable2  = "GetIfTable2"
	procGetIfEntry2  = "GetIfEntry2"
	procFreeMibTable = "FreeMibTable"

	ifMaxStringSize     = 256
	ifMaxPhysAddressLen = 32
	ifOperStatusUp      = 1

	// IANA IFTYPE constants from ipifcons.h.
	ifTypeEthernetCSMACD = 6
	ifTypePPP            = 23
	ifTypeSoftwareLoop   = 24
	ifTypeIEEE80211      = 71
	ifTypeTunnel         = 131
	ifTypeWWANPP         = 243
	ifTypeWWANPP2        = 244

	// MIB_IF_ROW2 InterfaceAndOperStatusFlags bitmasks.
	flagHardwareInterface = 1 << 0
	flagFilterInterface   = 1 << 1
	flagConnectorPresent  = 1 << 2
	flagEndPointInterface = 1 << 7

	// Unknown link speed sentinel in MIB_IF_ROW2.
	unknownLinkSpeed = ^uint64(0)
)

var (
	fnGetIfTable2  = modIphlpapi.NewProc(procGetIfTable2)
	fnGetIfEntry2  = modIphlpapi.NewProc(procGetIfEntry2)
	fnFreeMibTable = modIphlpapi.NewProc(procFreeMibTable)
)

// mibIfRow2 matches MIB_IF_ROW2 in netioapi.h (1352 bytes on 64-bit Windows).
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               windows.GUID
	Alias                       [ifMaxStringSize + 1]uint16
	Description                 [ifMaxStringSize + 1]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [ifMaxPhysAddressLen]byte
	PermanentPhysicalAddress    [ifMaxPhysAddressLen]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags byte
	_                           [3]byte
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 windows.GUID
	ConnectionType              uint32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

type mibIfTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIfRow2
}

// AdapterReader queries Windows IP Helper APIs (GetIfTable2 and GetIfEntry2).
type AdapterReader struct{}

// NewAdapterReader creates a Windows AdapterReader.
func NewAdapterReader() *AdapterReader {
	return &AdapterReader{}
}

// ReadActive enumerates operational Windows interfaces, selects the primary active
// adapter, refreshes its counters with GetIfEntry2, and derives heuristic VPN state.
func (r *AdapterReader) ReadActive(ctx context.Context) (probe.AdapterInfo, error) {
	if err := ctx.Err(); err != nil {
		return probe.AdapterInfo{}, err
	}
	if err := modIphlpapi.Load(); err != nil {
		return probe.AdapterInfo{}, fmt.Errorf("load iphlpapi: %w", err)
	}

	var tablePtr *mibIfTable2
	ret, _, _ := fnGetIfTable2.Call(uintptr(unsafe.Pointer(&tablePtr)))
	if ret != 0 || tablePtr == nil {
		return probe.AdapterInfo{}, fmt.Errorf("GetIfTable2 failed with code %d", ret)
	}
	defer fnFreeMibTable.Call(uintptr(unsafe.Pointer(tablePtr)))

	count := int(tablePtr.NumEntries)
	if count == 0 {
		return probe.AdapterInfo{
			Media:       domain.MediaTypeUnknown,
			Operational: false,
			VPNState:    domain.VPNStateUnknown,
		}, nil
	}

	rows := unsafe.Slice(&tablePtr.Table[0], count)

	var (
		bestPrimary *mibIfRow2
		bestScore   int
		vpnUp       bool
		sawPhysical bool
	)

	for i := range rows {
		row := &rows[i]
		if row.Type == ifTypeSoftwareLoop {
			continue
		}
		if row.InterfaceAndOperStatusFlags&flagFilterInterface != 0 {
			continue
		}
		isUp := row.OperStatus == ifOperStatusUp
		alias := windows.UTF16ToString(row.Alias[:])
		desc := windows.UTF16ToString(row.Description[:])

		if isUp && isVPNHeuristic(row.Type, row.TunnelType, alias, desc) {
			vpnUp = true
		}

		if !isUp {
			continue
		}

		isHardware := row.InterfaceAndOperStatusFlags&flagHardwareInterface != 0
		if isHardware {
			sawPhysical = true
		}

		score := scoreCandidate(row, isHardware, alias, desc)
		if score > bestScore {
			bestScore = score
			bestPrimary = row
		}
	}

	vpnState := domain.VPNStateUnknown
	if vpnUp {
		vpnState = domain.VPNStateConnected
	} else if sawPhysical {
		vpnState = domain.VPNStateDisconnected
	}

	if bestPrimary == nil {
		return probe.AdapterInfo{
			Media:       domain.MediaTypeUnknown,
			Operational: false,
			VPNState:    vpnState,
		}, nil
	}

	// Refresh the selected interface directly via GetIfEntry2 as specified.
	var entry mibIfRow2
	entry.InterfaceLuid = bestPrimary.InterfaceLuid
	if ret2, _, _ := fnGetIfEntry2.Call(uintptr(unsafe.Pointer(&entry))); ret2 == 0 {
		bestPrimary = &entry
	}

	rxBps := bestPrimary.ReceiveLinkSpeed
	if rxBps == unknownLinkSpeed {
		rxBps = 0
	}
	txBps := bestPrimary.TransmitLinkSpeed
	if txBps == unknownLinkSpeed {
		txBps = 0
	}

	return probe.AdapterInfo{
		InterfaceID: bestPrimary.InterfaceGuid.String(),
		Alias:       windows.UTF16ToString(bestPrimary.Alias[:]),
		Description: windows.UTF16ToString(bestPrimary.Description[:]),
		Media:       classifyMedia(bestPrimary.Type),
		Operational: bestPrimary.OperStatus == ifOperStatusUp,
		RxBps:       rxBps,
		TxBps:       txBps,
		VPNState:    vpnState,
		NetworkID:   bestPrimary.NetworkGuid.String(),
		BytesIn:     bestPrimary.InOctets,
		BytesOut:    bestPrimary.OutOctets,
		ErrorsIn:    bestPrimary.InErrors,
		ErrorsOut:   bestPrimary.OutErrors,
	}, nil
}

func classifyMedia(ifType uint32) domain.MediaType {
	switch ifType {
	case ifTypeIEEE80211:
		return domain.MediaTypeWiFi
	case ifTypeEthernetCSMACD:
		return domain.MediaTypeEthernet
	case ifTypeWWANPP, ifTypeWWANPP2:
		return domain.MediaTypeCellular
	case ifTypeTunnel, ifTypePPP:
		return domain.MediaTypeTunnel
	case ifTypeSoftwareLoop:
		return domain.MediaTypeLoopback
	default:
		return domain.MediaTypeOther
	}
}

func isVPNHeuristic(ifType, tunnelType uint32, alias, desc string) bool {
	if ifType == ifTypePPP {
		return true
	}
	combined := strings.ToLower(alias + " " + desc)
	// Generic non-vendor-specific tunnel/VPN indicators.
	if strings.Contains(combined, "vpn") || strings.Contains(combined, "wireguard") || strings.Contains(combined, "wintun") || strings.Contains(combined, "tap-") {
		return true
	}
	if ifType == ifTypeTunnel && tunnelType != 0 {
		// Exclude standard OS transition tunnels (teredo/isatap/6to4).
		if !strings.Contains(combined, "teredo") && !strings.Contains(combined, "isatap") && !strings.Contains(combined, "6to4") && !strings.Contains(combined, "ip-https") {
			return true
		}
	}
	return false
}

func scoreCandidate(row *mibIfRow2, isHardware bool, alias, desc string) int {
	combined := strings.ToLower(alias + " " + desc)
	// Deprioritize virtual, hypervisor, VPN tunnel, loopback, and Bluetooth adapters so they
	// do not flap against the physical Wi-Fi or wired Ethernet NIC.
	if isVPNHeuristic(row.Type, row.TunnelType, alias, desc) ||
		strings.Contains(combined, "vethernet") ||
		strings.Contains(combined, "virtual") ||
		strings.Contains(combined, "hyper-v") ||
		strings.Contains(combined, "bluetooth") ||
		strings.Contains(combined, "loopback") ||
		strings.Contains(combined, "vmware") ||
		strings.Contains(combined, "vbox") {
		return 1
	}
	score := 10
	if isHardware {
		score += 50
	}
	if row.InterfaceAndOperStatusFlags&flagConnectorPresent != 0 {
		score += 20
	}
	if row.Type == ifTypeEthernetCSMACD || row.Type == ifTypeIEEE80211 {
		score += 30
	}
	if row.InOctets > 0 || row.OutOctets > 0 {
		score += 15
	}
	if row.ReceiveLinkSpeed > 0 && row.ReceiveLinkSpeed != unknownLinkSpeed {
		score += 10
	}
	return score
}
