//go:build windows

package windowsprobe

import (
	"context"
	"fmt"
	"unsafe"

	"github.com/netpulse/netpulse-win/internal/probe"
	"golang.org/x/sys/windows"
)

const (
	wlanapiDLLName         = "wlanapi.dll"
	procWlanOpenHandle     = "WlanOpenHandle"
	procWlanCloseHandle    = "WlanCloseHandle"
	procWlanEnumInterfaces = "WlanEnumInterfaces"
	procWlanQueryInterface = "WlanQueryInterface"
	procWlanFreeMemory     = "WlanFreeMemory"

	wlanClientVersionVista          = 2
	wlanInterfaceStateConnected     = 1
	wlanIntfOpcodeCurrentConnection = 7
	wlanMaxNameLength               = 256
	dot11SSIDMaxLength              = 32
	dot11BSSIDLength                = 6
)

var (
	modWlanapi           = windows.NewLazySystemDLL(wlanapiDLLName)
	fnWlanOpenHandle     = modWlanapi.NewProc(procWlanOpenHandle)
	fnWlanCloseHandle    = modWlanapi.NewProc(procWlanCloseHandle)
	fnWlanEnumInterfaces = modWlanapi.NewProc(procWlanEnumInterfaces)
	fnWlanQueryInterface = modWlanapi.NewProc(procWlanQueryInterface)
	fnWlanFreeMemory     = modWlanapi.NewProc(procWlanFreeMemory)
)

type wlanInterfaceInfo struct {
	InterfaceGUID windows.GUID
	Description   [wlanMaxNameLength]uint16
	State         uint32
}

type wlanInterfaceInfoList struct {
	NumberOfItems uint32
	Index         uint32
	InterfaceInfo [1]wlanInterfaceInfo
}

type dot11SSID struct {
	SSIDLength uint32
	SSID       [dot11SSIDMaxLength]byte
}

type wlanAssociationAttributes struct {
	Dot11SSID         dot11SSID
	Dot11BSSType      uint32
	Dot11BSSID        [dot11BSSIDLength]byte
	_                 [2]byte
	Dot11PhyType      uint32
	Dot11PhyIndex     uint32
	WlanSignalQuality uint32
	RxRate            uint32
	TxRate            uint32
}

type wlanConnectionAttributesPrefix struct {
	State                     uint32
	ConnectionMode            uint32
	ProfileName               [wlanMaxNameLength]uint16
	WlanAssociationAttributes wlanAssociationAttributes
}

// WiFiReader queries Windows Native Wi-Fi (wlanapi.dll) association attributes.
type WiFiReader struct{}

// NewWiFiReader creates a Windows WiFiReader.
func NewWiFiReader() *WiFiReader {
	return &WiFiReader{}
}

// ReadCurrent returns active Wi-Fi association attributes or ErrWiFiUnavailable when
// no Wi-Fi service or connected WLAN interface is present.
func (r *WiFiReader) ReadCurrent(ctx context.Context) (*probe.WiFiInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := modWlanapi.Load(); err != nil {
		return nil, fmt.Errorf("%w: load wlanapi: %v", probe.ErrWiFiUnavailable, err)
	}

	var (
		negotiated uint32
		handle     windows.Handle
	)
	ret, _, _ := fnWlanOpenHandle.Call(
		uintptr(wlanClientVersionVista),
		0,
		uintptr(unsafe.Pointer(&negotiated)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if ret != 0 {
		return nil, fmt.Errorf("%w: WlanOpenHandle code %d", probe.ErrWiFiUnavailable, ret)
	}
	defer fnWlanCloseHandle.Call(uintptr(handle), 0)

	var listPtr *wlanInterfaceInfoList
	ret, _, _ = fnWlanEnumInterfaces.Call(
		uintptr(handle),
		0,
		uintptr(unsafe.Pointer(&listPtr)),
	)
	if ret != 0 || listPtr == nil {
		return nil, fmt.Errorf("%w: WlanEnumInterfaces code %d", probe.ErrWiFiUnavailable, ret)
	}
	defer fnWlanFreeMemory.Call(uintptr(unsafe.Pointer(listPtr)))

	if listPtr.NumberOfItems == 0 {
		return nil, fmt.Errorf("%w: no wlan interfaces", probe.ErrWiFiUnavailable)
	}

	ifaces := unsafe.Slice(&listPtr.InterfaceInfo[0], int(listPtr.NumberOfItems))
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.State != wlanInterfaceStateConnected {
			continue
		}
		var (
			dataSize        uint32
			attrs           *wlanConnectionAttributesPrefix
			opcodeValueType uint32
		)
		ret, _, _ := fnWlanQueryInterface.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&iface.InterfaceGUID)),
			uintptr(wlanIntfOpcodeCurrentConnection),
			0,
			uintptr(unsafe.Pointer(&dataSize)),
			uintptr(unsafe.Pointer(&attrs)),
			uintptr(unsafe.Pointer(&opcodeValueType)),
		)
		if ret != 0 || attrs == nil {
			continue
		}
		defer fnWlanFreeMemory.Call(uintptr(unsafe.Pointer(attrs)))

		if uintptr(dataSize) < unsafe.Sizeof(wlanConnectionAttributesPrefix{}) {
			continue
		}
		assoc := attrs.WlanAssociationAttributes

		ssidLen := int(assoc.Dot11SSID.SSIDLength)
		if ssidLen > dot11SSIDMaxLength {
			ssidLen = dot11SSIDMaxLength
		}
		ssid := string(assoc.Dot11SSID.SSID[:ssidLen])
		bssid := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
			assoc.Dot11BSSID[0], assoc.Dot11BSSID[1], assoc.Dot11BSSID[2],
			assoc.Dot11BSSID[3], assoc.Dot11BSSID[4], assoc.Dot11BSSID[5],
		)

		return &probe.WiFiInfo{
			InterfaceGUID: iface.InterfaceGUID.String(),
			SSID:          ssid,
			BSSID:         bssid,
			PHYType:       dot11PhyTypeName(assoc.Dot11PhyType),
			SignalQuality: int(assoc.WlanSignalQuality),
			RxRateKbps:    assoc.RxRate,
			TxRateKbps:    assoc.TxRate,
		}, nil
	}

	return nil, fmt.Errorf("%w: no connected wlan interface", probe.ErrWiFiUnavailable)
}

func dot11PhyTypeName(phy uint32) string {
	switch phy {
	case 1:
		return "fhss"
	case 2:
		return "dsss"
	case 3:
		return "irbaseband"
	case 4:
		return "ofdm"
	case 5:
		return "hrdsss"
	case 6:
		return "erp"
	case 7:
		return "ht"
	case 8:
		return "vht"
	case 9:
		return "dmg"
	case 10:
		return "he"
	case 11:
		return "eht"
	default:
		return "unknown"
	}
}
