package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleConfigValidatesInServiceMode(t *testing.T) {
	p := filepath.Join("..", "..", "configs", "netpulse.example.yaml")
	cfg, err := Load(p, LoadOptions{ServiceMode: true})
	if err != nil {
		t.Fatalf("example config failed validation: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1:8080" {
		t.Fatalf("unexpected default listen address: %q", cfg.Server.Listen)
	}
	if len(cfg.Probes.RTT.Targets) < 2 {
		t.Fatalf("expected at least 2 example targets")
	}
}

func TestGrafanaDashboardJSONValidAndComplete(t *testing.T) {
	p := filepath.Join("..", "..", "deployments", "grafana", "dashboards", "netpulse.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read dashboard json: %v", err)
	}
	var dash struct {
		UID    string `json:"uid"`
		Title  string `json:"title"`
		Panels []struct {
			ID    int    `json:"id"`
			Title string `json:"title"`
			Type  string `json:"type"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatalf("dashboard json invalid: %v", err)
	}
	if dash.UID != "netpulse-win-overview" {
		t.Fatalf("expected stable uid netpulse-win-overview, got %q", dash.UID)
	}
	if len(dash.Panels) < 12 {
		t.Fatalf("expected comprehensive panels across all 5 rows, got %d", len(dash.Panels))
	}
	text := string(raw)
	for _, metric := range []string{
		"histogram_quantile(0.95, sum by (le,target) (rate(netpulse_rtt_seconds_bucket[$__rate_interval])))",
		"netpulse_jitter_seconds",
		"netpulse_packet_loss_ratio",
		"netpulse_dns_lookup_seconds_bucket",
		"netpulse_throughput_mbps",
		"netpulse_link_speed_bps",
		"netpulse_wifi_signal_quality_ratio",
		"netpulse_interface_up",
		"netpulse_vpn_connected",
		"netpulse_observations_dropped_total",
		"netpulse_store_batches_written_total",
		"netpulse_probe_last_success_timestamp_seconds",
		"netpulse_build_info",
		"yesoreyeram-infinity-datasource",
		"/api/v1/diagnoses",
		"/api/v1/events",
	} {
		if !strings.Contains(text, metric) {
			t.Errorf("dashboard missing expected metric expression %q", metric)
		}
	}
}
