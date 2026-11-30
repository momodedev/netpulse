//go:build !windows

package windowsprobe

import (
	"context"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/probe"
)

// ICMPEchoer is a non-Windows stub returning ErrICMPUnavailable.
type ICMPEchoer struct{}

// NewICMPEchoer creates the non-Windows ICMP stub.
func NewICMPEchoer() *ICMPEchoer {
	return &ICMPEchoer{}
}

// Ping reports that Windows IcmpSendEcho2 is unavailable on this platform.
func (e *ICMPEchoer) Ping(_ context.Context, _ string, _ time.Duration) (probe.ICMPResult, error) {
	return probe.ICMPResult{
		Success:    false,
		ErrorClass: domain.ErrorClassICMPUnavailable,
	}, probe.ErrICMPUnavailable
}
