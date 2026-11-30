//go:build windows

package windowsprobe

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
	"unsafe"

	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/internal/probe"
	"golang.org/x/sys/windows"
)

const (
	iphlpapiDLLName         = "iphlpapi.dll"
	procIcmpCreateFile      = "IcmpCreateFile"
	procIcmpCloseHandle     = "IcmpCloseHandle"
	procIcmpSendEcho2       = "IcmpSendEcho2"
	icmpPayloadSize         = 32
	icmpErrorExtraBytes     = 8
	icmpReplyBufferPadding  = 64
	ipStatusSuccess         = 0
	ipStatusReqTimedOut     = 11010
	ipStatusDestNetUnreach  = 11002
	ipStatusDestHostUnreach = 11003
	minTimeoutMs            = 1
)

var (
	modIphlpapi       = windows.NewLazySystemDLL(iphlpapiDLLName)
	fnIcmpCreateFile  = modIphlpapi.NewProc(procIcmpCreateFile)
	fnIcmpCloseHandle = modIphlpapi.NewProc(procIcmpCloseHandle)
	fnIcmpSendEcho2   = modIphlpapi.NewProc(procIcmpSendEcho2)
)

// ipOptionInformation32 matches IP_OPTION_INFORMATION32 in ipexport.h.
type ipOptionInformation32 struct {
	TTL         byte
	Tos         byte
	Flags       byte
	OptionsSize byte
	OptionsData uint32
}

// icmpEchoReply32 matches ICMP_ECHO_REPLY32 (64-bit) and ICMP_ECHO_REPLY (32-bit) in ipexport.h.
type icmpEchoReply32 struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uint32
	Options       ipOptionInformation32
}

// ICMPEchoer implements probe.ICMPEchoer via Windows IcmpSendEcho2 without raw sockets.
type ICMPEchoer struct {
	resolver *net.Resolver
}

// NewICMPEchoer creates a Windows ICMP echoer backed by iphlpapi.dll.
func NewICMPEchoer() *ICMPEchoer {
	return &ICMPEchoer{resolver: net.DefaultResolver}
}

// Ping sends a synchronous IPv4 ICMP echo request using IcmpSendEcho2.
func (e *ICMPEchoer) Ping(ctx context.Context, host string, timeout time.Duration) (probe.ICMPResult, error) {
	if err := modIphlpapi.Load(); err != nil {
		return probe.ICMPResult{ErrorClass: domain.ErrorClassICMPUnavailable}, fmt.Errorf("%w: %v", probe.ErrICMPUnavailable, err)
	}
	if err := fnIcmpSendEcho2.Find(); err != nil {
		return probe.ICMPResult{ErrorClass: domain.ErrorClassICMPUnavailable}, fmt.Errorf("%w: %v", probe.ErrICMPUnavailable, err)
	}

	ip4, err := e.resolveIPv4(ctx, host)
	if err != nil {
		return probe.ICMPResult{ErrorClass: domain.ErrorClassDNSError}, err
	}

	handle, _, callErr := fnIcmpCreateFile.Call()
	if handle == uintptr(windows.InvalidHandle) || handle == 0 {
		return probe.ICMPResult{
			ResolvedIP: ip4.String(),
			ErrorClass: domain.ErrorClassICMPUnavailable,
		}, fmt.Errorf("%w: IcmpCreateFile: %v", probe.ErrICMPUnavailable, callErr)
	}
	defer fnIcmpCloseHandle.Call(handle)

	effectiveTimeout := timeout
	if deadline, ok := ctx.Deadline(); ok {
		rem := time.Until(deadline)
		if rem <= 0 {
			return probe.ICMPResult{ResolvedIP: ip4.String(), ErrorClass: domain.ErrorClassTimeout}, context.DeadlineExceeded
		}
		if effectiveTimeout <= 0 || rem < effectiveTimeout {
			effectiveTimeout = rem
		}
	}
	timeoutMs := uint32(effectiveTimeout.Milliseconds())
	if timeoutMs < minTimeoutMs {
		timeoutMs = minTimeoutMs
	}

	payload := make([]byte, icmpPayloadSize)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}

	replySize := int(unsafe.Sizeof(icmpEchoReply32{})) + len(payload) + icmpErrorExtraBytes + icmpReplyBufferPadding
	replyBuf := make([]byte, replySize)

	destAddr := binary.LittleEndian.Uint32(ip4)

	start := time.Now()
	ret, _, sendErr := fnIcmpSendEcho2.Call(
		handle,
		0, // Event = NULL -> synchronous call
		0, // ApcRoutine = NULL
		0, // ApcContext = NULL
		uintptr(destAddr),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(uint16(len(payload))),
		0, // RequestOptions = NULL
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(uint32(len(replyBuf))),
		uintptr(timeoutMs),
	)
	wallRTT := time.Since(start)

	if ctx.Err() != nil {
		return probe.ICMPResult{ResolvedIP: ip4.String(), ErrorClass: domain.ErrorClassCancelled}, ctx.Err()
	}

	if ret == 0 {
		errClass := classifyICMPLastError(sendErr)
		return probe.ICMPResult{
			ResolvedIP: ip4.String(),
			ErrorClass: errClass,
		}, sendErr
	}

	reply := (*icmpEchoReply32)(unsafe.Pointer(&replyBuf[0]))
	if reply.Status != ipStatusSuccess {
		return probe.ICMPResult{
			ResolvedIP: ip4.String(),
			ErrorClass: classifyIPStatus(reply.Status),
		}, fmt.Errorf("icmp reply status %d", reply.Status)
	}

	rtt := time.Duration(reply.RoundTripTime) * time.Millisecond
	if rtt == 0 && wallRTT > 0 {
		// Preserve sub-millisecond resolution when Windows rounds RoundTripTime to 0 ms.
		rtt = wallRTT
	}

	return probe.ICMPResult{
		RTT:        rtt,
		ResolvedIP: ip4.String(),
		Success:    true,
		ErrorClass: domain.ErrorClassNone,
	}, nil
}

func (e *ICMPEchoer) resolveIPv4(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("%w: ipv4 address required", probe.ErrICMPUnavailable)
	}
	ips, err := e.resolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
	}
	return nil, fmt.Errorf("no ipv4 address found for %q", host)
}

func classifyIPStatus(status uint32) domain.ErrorClass {
	switch status {
	case ipStatusReqTimedOut:
		return domain.ErrorClassTimeout
	case ipStatusDestNetUnreach, ipStatusDestHostUnreach:
		return domain.ErrorClassUnreachable
	default:
		return domain.ErrorClassOther
	}
}

func classifyICMPLastError(err error) domain.ErrorClass {
	if errno, ok := err.(windows.Errno); ok {
		switch uint32(errno) {
		case ipStatusReqTimedOut:
			return domain.ErrorClassTimeout
		case ipStatusDestNetUnreach, ipStatusDestHostUnreach:
			return domain.ErrorClassUnreachable
		case uint32(windows.ERROR_NOT_SUPPORTED), uint32(windows.ERROR_ACCESS_DENIED):
			return domain.ErrorClassICMPUnavailable
		}
	}
	return domain.ErrorClassOther
}
