package domain

import "time"

// EventType identifies discrete state transitions and anomalies.
type EventType string

const (
	EventAdapterChange      EventType = "adapter_change"
	EventNetworkChange      EventType = "network_change"
	EventVPNTransition      EventType = "vpn_transition"
	EventLinkRateChange     EventType = "link_rate_change"
	EventConnectivityChange EventType = "connectivity_change"
	EventWiFiRoaming        EventType = "wifi_roaming"
	EventICMPUnavailable    EventType = "icmp_unavailable"
	EventAnomaly            EventType = "anomaly"
	EventDiagnosisCreated   EventType = "diagnosis_created"
	EventThroughputComplete EventType = "throughput_completed"
)

// Severity classifies the operational importance of an event.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Event represents a state-change or anomaly record persisted in the events table.
type Event struct {
	ID         int64
	OccurredAt time.Time
	Type       EventType
	Severity   Severity
	SubjectID  string
	Details    map[string]string
}
