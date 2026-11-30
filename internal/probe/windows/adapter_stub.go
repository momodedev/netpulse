//go:build !windows

package windowsprobe

import (
	"context"
	"net"

	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/probe"
)

// AdapterReader provides a portable fallback interface reader on non-Windows platforms.
type AdapterReader struct{}

// NewAdapterReader creates a portable AdapterReader stub.
func NewAdapterReader() *AdapterReader {
	return &AdapterReader{}
}

// ReadActive inspects net.Interfaces to return basic active interface status.
func (r *AdapterReader) ReadActive(ctx context.Context) (probe.AdapterInfo, error) {
	if err := ctx.Err(); err != nil {
		return probe.AdapterInfo{}, err
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return probe.AdapterInfo{}, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		return probe.AdapterInfo{
			InterfaceID: iface.Name,
			Alias:       iface.Name,
			Media:       domain.MediaTypeOther,
			Operational: true,
			VPNState:    domain.VPNStateUnknown,
		}, nil
	}
	return probe.AdapterInfo{
		Media:       domain.MediaTypeUnknown,
		Operational: false,
		VPNState:    domain.VPNStateUnknown,
	}, nil
}
