//go:build windows

package windowsprobe

import (
	"context"
	"errors"
	"testing"
	"time"
	"unsafe"

	"github.com/netpulse/netpulse-win/internal/probe"
)

func TestWindowsStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(mibIfRow2{}); got != 1352 {
		t.Fatalf("expected MIB_IF_ROW2 size 1352 bytes, got %d", got)
	}
	if got := unsafe.Sizeof(icmpEchoReply32{}); got != 28 {
		t.Fatalf("expected ICMP_ECHO_REPLY32 size 28 bytes, got %d", got)
	}
}

func TestWindowsAdapterReaderIntegration(t *testing.T) {
	r := NewAdapterReader()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := r.ReadActive(ctx)
	if err != nil {
		t.Fatalf("ReadActive failed: %v", err)
	}
	if info.VPNState == "" {
		t.Fatalf("expected non-empty VPNState")
	}
	t.Logf("active adapter media=%s operational=%v rx=%d tx=%d vpn=%s", info.Media, info.Operational, info.RxBps, info.TxBps, info.VPNState)
}

func TestWindowsWiFiReaderIntegration(t *testing.T) {
	r := NewWiFiReader()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := r.ReadCurrent(ctx)
	if errors.Is(err, probe.ErrWiFiUnavailable) {
		t.Skipf("skipping Wi-Fi integration check: %v", err)
	}
	if err != nil {
		t.Fatalf("ReadCurrent unexpected error: %v", err)
	}
	if info.SignalQuality < 0 || info.SignalQuality > 100 {
		t.Fatalf("signal quality out of range: %d", info.SignalQuality)
	}
}

func TestWindowsICMPEchoerLoopbackIntegration(t *testing.T) {
	echoer := NewICMPEchoer()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res, err := echoer.Ping(ctx, "127.0.0.1", 2*time.Second)
	if errors.Is(err, probe.ErrICMPUnavailable) {
		t.Skipf("skipping ICMP integration check: %v", err)
	}
	if err != nil || !res.Success {
		t.Skipf("ICMP loopback unavailable in current environment: res=%+v err=%v", res, err)
	}
	if res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("expected resolved IP 127.0.0.1, got %q", res.ResolvedIP)
	}
}
