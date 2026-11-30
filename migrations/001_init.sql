CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    value_real REAL NOT NULL,
    unit TEXT NOT NULL,
    success INTEGER NOT NULL,
    error_class TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_samples_kind_target_observed
    ON samples(kind, target_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_samples_observed_at
    ON samples(observed_at);

CREATE TABLE IF NOT EXISTS adapter_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT NOT NULL,
    interface_hash TEXT NOT NULL,
    media TEXT NOT NULL,
    operational INTEGER NOT NULL,
    rx_bps INTEGER NOT NULL,
    tx_bps INTEGER NOT NULL,
    signal_quality INTEGER,
    estimated_rssi_dbm INTEGER,
    vpn_state TEXT NOT NULL,
    network_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_adapter_snapshots_observed_at
    ON adapter_snapshots(observed_at);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_events_occurred_at
    ON events(occurred_at);

CREATE TABLE IF NOT EXISTS rollups (
    window_start TEXT NOT NULL,
    window_seconds INTEGER NOT NULL,
    kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    count INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    min REAL NOT NULL,
    mean REAL NOT NULL,
    p50 REAL NOT NULL,
    p95 REAL NOT NULL,
    p99 REAL NOT NULL,
    max REAL NOT NULL,
    PRIMARY KEY (window_start, window_seconds, kind, subject_id)
);

CREATE INDEX IF NOT EXISTS idx_rollups_window
    ON rollups(window_seconds, window_start);

CREATE TABLE IF NOT EXISTS diagnoses (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    likely_cause TEXT NOT NULL,
    confidence REAL NOT NULL,
    summary TEXT NOT NULL,
    report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_diagnoses_created_at
    ON diagnoses(created_at);
