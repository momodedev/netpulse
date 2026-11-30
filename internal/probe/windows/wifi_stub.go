//go:build !windows

package windowsprobe

import (
	"context"

	"github.com/netpulse/netpulse-win/internal/probe"
)

// WiFiReader is a non-Windows stub returning ErrWiFiUnavailable.
type WiFiReader struct{}

// NewWiFiReader creates the non-Windows Wi-Fi stub.
func NewWiFiReader() *WiFiReader {
	return &WiFiReader{}
}

// ReadCurrent reports that Windows Native Wi-Fi is unavailable on this platform.
func (r *WiFiReader) ReadCurrent(_ context.Context) (*probe.WiFiInfo, error) {
	return nil, probe.ErrWiFiUnavailable
}
