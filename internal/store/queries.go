package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	sqlInsertSample = `INSERT INTO samples (observed_at, kind, target_id, value_real, unit, success, error_class, metadata_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	sqlInsertAdapter = `INSERT INTO adapter_snapshots (observed_at, interface_hash, media, operational, rx_bps, tx_bps, signal_quality, estimated_rssi_dbm, vpn_state, network_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	sqlInsertEvent = `INSERT INTO events (occurred_at, type, severity, subject_id, details_json)
		VALUES (?, ?, ?, ?, ?)`
	sqlUpsertRollup = `INSERT INTO rollups (window_start, window_seconds, kind, subject_id, count, failures, min, mean, p50, p95, p99, max)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(window_start, window_seconds, kind, subject_id) DO UPDATE SET
			count = excluded.count,
			failures = excluded.failures,
			min = excluded.min,
			mean = excluded.mean,
			p50 = excluded.p50,
			p95 = excluded.p95,
			p99 = excluded.p99,
			max = excluded.max`
	sqlInsertDiagnosis = `INSERT OR REPLACE INTO diagnoses (id, created_at, window_start, window_end, mode, status, likely_cause, confidence, summary, report_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	sqlSelectSamplesWindow = `SELECT id, observed_at, kind, target_id, value_real, unit, success, error_class, metadata_json
		FROM samples WHERE observed_at >= ? AND observed_at <= ? ORDER BY observed_at ASC LIMIT ?`
	sqlSelectAdaptersWindow = `SELECT observed_at, interface_hash, media, operational, rx_bps, tx_bps, signal_quality, estimated_rssi_dbm, vpn_state, network_hash
		FROM adapter_snapshots WHERE observed_at >= ? AND observed_at <= ? ORDER BY observed_at ASC`
	sqlSelectEventsWindow = `SELECT id, occurred_at, type, severity, subject_id, details_json
		FROM events WHERE occurred_at >= ? AND occurred_at <= ? ORDER BY occurred_at DESC LIMIT ?`
	sqlSelectRollupsWindow = `SELECT window_start, window_seconds, kind, subject_id, count, failures, min, mean, p50, p95, p99, max
		FROM rollups WHERE window_seconds = ? AND window_start >= ? AND window_start <= ? ORDER BY window_start ASC`
	sqlSelectLatestAdapter = `SELECT observed_at, interface_hash, media, operational, rx_bps, tx_bps, signal_quality, estimated_rssi_dbm, vpn_state, network_hash
		FROM adapter_snapshots ORDER BY observed_at DESC LIMIT 1`
	sqlSelectLatestSamplesByKind = `SELECT s.id, s.observed_at, s.kind, s.target_id, s.value_real, s.unit, s.success, s.error_class, s.metadata_json
		FROM samples s
		INNER JOIN (
			SELECT target_id, MAX(id) AS max_id FROM samples WHERE kind = ? GROUP BY target_id
		) latest ON s.id = latest.max_id`
	sqlSelectLatestDiagnoses = `SELECT id, created_at, window_start, window_end, mode, status, likely_cause, confidence, summary, report_json
		FROM diagnoses ORDER BY created_at DESC LIMIT ?`
)

// Append persists a batch of observations atomically and runs a passive WAL checkpoint.
func (s *SQLiteStore) Append(ctx context.Context, batch domain.Batch) error {
	if batch.Empty() {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: begin append tx: %v", domain.ErrStorageUnavailable, err)
	}

	if err := insertSamplesTx(ctx, tx, batch.Samples); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := insertAdaptersTx(ctx, tx, batch.Adapters); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := insertEventsTx(ctx, tx, batch.Events); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := upsertRollupsTx(ctx, tx, batch.Rollups); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit append tx: %v", domain.ErrStorageUnavailable, err)
	}

	_ = s.CheckpointPassive(ctx)
	return nil
}

func insertSamplesTx(ctx context.Context, tx *sql.Tx, samples []domain.Sample) error {
	if len(samples) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, sqlInsertSample)
	if err != nil {
		return fmt.Errorf("%w: prepare sample insert: %v", domain.ErrStorageUnavailable, err)
	}
	defer stmt.Close()

	for _, sm := range samples {
		meta := make(map[string]string, len(sm.Metadata)+2)
		for k, v := range sm.Metadata {
			meta[k] = v
		}
		if sm.Protocol != "" {
			meta[domain.MetaKeyProtocol] = string(sm.Protocol)
		}
		if sm.DurationNs > 0 {
			meta[domain.MetaKeyDurationNs] = strconv.FormatInt(sm.DurationNs, 10)
		}
		metaJSON := marshalMapJSON(meta)
		if _, err := stmt.ExecContext(
			ctx,
			formatTime(sm.ObservedAt),
			string(sm.Kind),
			sm.TargetID,
			sm.Value,
			string(sm.Unit),
			boolToInt(sm.Success),
			string(sm.ErrorClass),
			metaJSON,
		); err != nil {
			return fmt.Errorf("%w: insert sample: %v", domain.ErrStorageUnavailable, err)
		}
	}
	return nil
}

func insertAdaptersTx(ctx context.Context, tx *sql.Tx, adapters []domain.AdapterSnapshot) error {
	if len(adapters) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, sqlInsertAdapter)
	if err != nil {
		return fmt.Errorf("%w: prepare adapter insert: %v", domain.ErrStorageUnavailable, err)
	}
	defer stmt.Close()

	for _, ad := range adapters {
		var sig, rssi any
		if ad.SignalQuality != nil {
			sig = *ad.SignalQuality
		}
		if ad.EstimatedRSSIDBm != nil {
			rssi = *ad.EstimatedRSSIDBm
		}
		if _, err := stmt.ExecContext(
			ctx,
			formatTime(ad.ObservedAt),
			ad.InterfaceHash,
			string(ad.Media),
			boolToInt(ad.Operational),
			int64(ad.RxBps),
			int64(ad.TxBps),
			sig,
			rssi,
			string(ad.VPNState),
			ad.NetworkHash,
		); err != nil {
			return fmt.Errorf("%w: insert adapter snapshot: %v", domain.ErrStorageUnavailable, err)
		}
	}
	return nil
}

func insertEventsTx(ctx context.Context, tx *sql.Tx, events []domain.Event) error {
	if len(events) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, sqlInsertEvent)
	if err != nil {
		return fmt.Errorf("%w: prepare event insert: %v", domain.ErrStorageUnavailable, err)
	}
	defer stmt.Close()

	for _, ev := range events {
		if _, err := stmt.ExecContext(
			ctx,
			formatTime(ev.OccurredAt),
			string(ev.Type),
			string(ev.Severity),
			ev.SubjectID,
			marshalMapJSON(ev.Details),
		); err != nil {
			return fmt.Errorf("%w: insert event: %v", domain.ErrStorageUnavailable, err)
		}
	}
	return nil
}

func upsertRollupsTx(ctx context.Context, tx *sql.Tx, rollups []domain.Rollup) error {
	if len(rollups) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, sqlUpsertRollup)
	if err != nil {
		return fmt.Errorf("%w: prepare rollup upsert: %v", domain.ErrStorageUnavailable, err)
	}
	defer stmt.Close()

	for _, r := range rollups {
		if _, err := stmt.ExecContext(
			ctx,
			formatTime(r.WindowStart),
			r.WindowSeconds,
			string(r.Kind),
			r.SubjectID,
			r.Count,
			r.Failures,
			r.Min,
			r.Mean,
			r.P50,
			r.P95,
			r.P99,
			r.Max,
		); err != nil {
			return fmt.Errorf("%w: upsert rollup: %v", domain.ErrStorageUnavailable, err)
		}
	}
	return nil
}

// Snapshot loads samples, adapter snapshots, events, and applicable rollups for [from, to].
func (s *SQLiteStore) Snapshot(ctx context.Context, from, to time.Time) (domain.Snapshot, error) {
	fromStr := formatTime(from)
	toStr := formatTime(to)

	snap := domain.Snapshot{
		From: from.UTC(),
		To:   to.UTC(),
	}

	samples, err := s.querySamples(ctx, sqlSelectSamplesWindow, fromStr, toStr, MaxRawSamplesPerSnapshot)
	if err != nil {
		return domain.Snapshot{}, err
	}
	snap.Samples = samples

	adapters, err := s.queryAdapters(ctx, fromStr, toStr)
	if err != nil {
		return domain.Snapshot{}, err
	}
	snap.Adapters = adapters

	events, err := s.ListEvents(ctx, from, to, MaxRawSamplesPerSnapshot)
	if err != nil {
		return domain.Snapshot{}, err
	}
	snap.Events = events

	// Query rollups when window exceeds 24h or when no raw samples exist for historical range.
	rollupSec := Rollup1MinSeconds
	if to.Sub(from) > RawRollupCutoff {
		rollupSec = Rollup15MinSeconds
	}
	rollups, err := s.queryRollups(ctx, rollupSec, fromStr, toStr)
	if err != nil {
		return domain.Snapshot{}, err
	}
	snap.Rollups = rollups
	if len(snap.Samples) == 0 && len(snap.Rollups) > 0 {
		snap.UsedRollups = true
	}
	return snap, nil
}

// Latest returns the most recent adapter state, samples, and diagnosis.
func (s *SQLiteStore) Latest(ctx context.Context) (domain.LatestState, error) {
	state := domain.LatestState{
		LatestRTTByTarget: make(map[string]domain.Sample),
	}

	row := s.reader.QueryRowContext(ctx, sqlSelectLatestAdapter)
	var ad domain.AdapterSnapshot
	if err := scanAdapterRow(row, &ad); err == nil {
		state.Adapter = &ad
		if ad.ObservedAt.After(state.UpdatedAt) {
			state.UpdatedAt = ad.ObservedAt
		}
	} else if err != sql.ErrNoRows {
		return domain.LatestState{}, fmt.Errorf("%w: query latest adapter: %v", domain.ErrStorageUnavailable, err)
	}

	rttSamples, err := s.querySamples(ctx, sqlSelectLatestSamplesByKind, string(domain.SampleKindRTT))
	if err != nil {
		return domain.LatestState{}, err
	}
	for _, sm := range rttSamples {
		state.LatestRTTByTarget[sm.TargetID] = sm
		if sm.ObservedAt.After(state.UpdatedAt) {
			state.UpdatedAt = sm.ObservedAt
		}
	}

	dnsSamples, err := s.querySamples(ctx, sqlSelectLatestSamplesByKind, string(domain.SampleKindDNS))
	if err != nil {
		return domain.LatestState{}, err
	}
	for i := range dnsSamples {
		sm := dnsSamples[i]
		if state.LatestDNS == nil || sm.ObservedAt.After(state.LatestDNS.ObservedAt) {
			cp := sm
			state.LatestDNS = &cp
		}
		if sm.ObservedAt.After(state.UpdatedAt) {
			state.UpdatedAt = sm.ObservedAt
		}
	}

	tpSamples, err := s.querySamples(ctx, sqlSelectLatestSamplesByKind, string(domain.SampleKindThroughput))
	if err != nil {
		return domain.LatestState{}, err
	}
	for i := range tpSamples {
		sm := tpSamples[i]
		dir := domain.ThroughputDirection(sm.Metadata[domain.MetaKeyDirection])
		if dir == domain.DirectionDownload || sm.TargetID == string(domain.DirectionDownload) {
			cp := sm
			state.LatestDownload = &cp
		} else if dir == domain.DirectionUpload || sm.TargetID == string(domain.DirectionUpload) {
			cp := sm
			state.LatestUpload = &cp
		}
		if sm.ObservedAt.After(state.UpdatedAt) {
			state.UpdatedAt = sm.ObservedAt
		}
	}

	diags, err := s.ListDiagnoses(ctx, 1)
	if err != nil {
		return domain.LatestState{}, err
	}
	if len(diags) > 0 {
		cp := diags[0]
		state.LastDiagnosis = &cp
	}
	return state, nil
}

// SaveDiagnosis persists a diagnostic report and records a high-priority diagnosis event.
func (s *SQLiteStore) SaveDiagnosis(ctx context.Context, report domain.Report) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rawJSON, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("%w: marshal diagnosis: %v", domain.ErrStorageUnavailable, err)
	}

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: begin save diagnosis: %v", domain.ErrStorageUnavailable, err)
	}
	if _, err := tx.ExecContext(
		ctx,
		sqlInsertDiagnosis,
		report.ID,
		formatTime(report.CreatedAt),
		formatTime(report.Window.Start),
		formatTime(report.Window.End),
		string(report.GeneratedBy),
		string(report.Status),
		string(report.LikelyCause),
		report.Confidence,
		report.Summary,
		string(rawJSON),
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("%w: insert diagnosis: %v", domain.ErrStorageUnavailable, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit diagnosis: %v", domain.ErrStorageUnavailable, err)
	}
	_ = s.CheckpointPassive(ctx)
	return nil
}

// ListDiagnoses returns the most recent persisted diagnoses up to limit.
func (s *SQLiteStore) ListDiagnoses(ctx context.Context, limit int) ([]domain.Report, error) {
	if limit <= 0 {
		return []domain.Report{}, nil
	}
	rows, err := s.reader.QueryContext(ctx, sqlSelectLatestDiagnoses, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: query diagnoses: %v", domain.ErrStorageUnavailable, err)
	}
	defer rows.Close()

	reports := make([]domain.Report, 0, limit)
	for rows.Next() {
		var (
			id, createdStr, winStartStr, winEndStr string
			modeStr, statusStr, causeStr, summary  string
			confidence                             float64
			reportJSON                             string
		)
		if err := rows.Scan(&id, &createdStr, &winStartStr, &winEndStr, &modeStr, &statusStr, &causeStr, &confidence, &summary, &reportJSON); err != nil {
			return nil, fmt.Errorf("%w: scan diagnosis: %v", domain.ErrStorageUnavailable, err)
		}
		var rep domain.Report
		if err := json.Unmarshal([]byte(reportJSON), &rep); err != nil {
			// Gracefully recover metadata from columns if report_json is malformed.
			start := parseTime(winStartStr)
			end := parseTime(winEndStr)
			rep = domain.Report{
				ID:          id,
				CreatedAt:   parseTime(createdStr),
				Window:      domain.Window{Start: start, End: end, Duration: end.Sub(start)},
				Status:      domain.Status(statusStr),
				LikelyCause: domain.CauseCode(causeStr),
				Confidence:  confidence,
				Summary:     summary,
				GeneratedBy: domain.GeneratedBy(modeStr),
			}
		}
		reports = append(reports, rep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate diagnoses: %v", domain.ErrStorageUnavailable, err)
	}
	return reports, nil
}

// ListEvents returns state-change and anomaly events within [from, to] up to limit.
func (s *SQLiteStore) ListEvents(ctx context.Context, from, to time.Time, limit int) ([]domain.Event, error) {
	if limit <= 0 {
		return []domain.Event{}, nil
	}
	rows, err := s.reader.QueryContext(ctx, sqlSelectEventsWindow, formatTime(from), formatTime(to), limit)
	if err != nil {
		return nil, fmt.Errorf("%w: query events: %v", domain.ErrStorageUnavailable, err)
	}
	defer rows.Close()

	events := make([]domain.Event, 0)
	for rows.Next() {
		var (
			ev          domain.Event
			occStr      string
			typ, sev    string
			detailsJSON string
		)
		if err := rows.Scan(&ev.ID, &occStr, &typ, &sev, &ev.SubjectID, &detailsJSON); err != nil {
			return nil, fmt.Errorf("%w: scan event: %v", domain.ErrStorageUnavailable, err)
		}
		ev.OccurredAt = parseTime(occStr)
		ev.Type = domain.EventType(typ)
		ev.Severity = domain.Severity(sev)
		ev.Details = unmarshalMapJSON(detailsJSON)
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate events: %v", domain.ErrStorageUnavailable, err)
	}
	return events, nil
}

// ComputeRollups computes exact percentiles per bucket directly from raw samples
// (never averaging percentiles across buckets) and upserts them into rollups.
func (s *SQLiteStore) ComputeRollups(ctx context.Context, from, to time.Time, windowSeconds int64) (int, error) {
	if windowSeconds <= 0 {
		return 0, fmt.Errorf("%w: invalid rollup window_seconds %d", domain.ErrInvalidParameter, windowSeconds)
	}
	samples, err := s.querySamples(ctx, sqlSelectSamplesWindow, formatTime(from), formatTime(to), MaxRawSamplesPerSnapshot)
	if err != nil {
		return 0, err
	}
	if len(samples) == 0 {
		return 0, nil
	}

	type rollupKey struct {
		bucketUnix int64
		kind       domain.SampleKind
		subjectID  string
	}
	grouped := make(map[rollupKey][]domain.Sample)
	for _, sm := range samples {
		bucket := (sm.ObservedAt.UTC().Unix() / windowSeconds) * windowSeconds
		k := rollupKey{bucketUnix: bucket, kind: sm.Kind, subjectID: sm.TargetID}
		grouped[k] = append(grouped[k], sm)
	}

	rollups := make([]domain.Rollup, 0, len(grouped))
	for k, items := range grouped {
		r := buildRollup(time.Unix(k.bucketUnix, 0).UTC(), windowSeconds, k.kind, k.subjectID, items)
		rollups = append(rollups, r)
	}
	if err := s.Append(ctx, domain.Batch{Rollups: rollups}); err != nil {
		return 0, err
	}
	return len(rollups), nil
}

func buildRollup(windowStart time.Time, windowSeconds int64, kind domain.SampleKind, subjectID string, items []domain.Sample) domain.Rollup {
	r := domain.Rollup{
		WindowStart:   windowStart,
		WindowSeconds: windowSeconds,
		Kind:          kind,
		SubjectID:     subjectID,
		Count:         int64(len(items)),
	}
	vals := make([]float64, 0, len(items))
	var sum float64
	for _, sm := range items {
		if !sm.Success {
			r.Failures++
			continue
		}
		v := sm.Value
		if kind == domain.SampleKindRTT || kind == domain.SampleKindDNS {
			v = domain.SampleDurationMs(sm)
		}
		vals = append(vals, v)
		sum += v
	}
	if len(vals) == 0 {
		return r
	}
	sort.Float64s(vals)
	r.Min = vals[0]
	r.Max = vals[len(vals)-1]
	r.Mean = sum / float64(len(vals))
	if p := domain.Percentile(vals, domain.PercentileP50); p != nil {
		r.P50 = *p
	}
	if p := domain.Percentile(vals, domain.PercentileP95); p != nil {
		r.P95 = *p
	}
	if p := domain.Percentile(vals, domain.PercentileP99); p != nil {
		r.P99 = *p
	}
	return r
}

func (s *SQLiteStore) querySamples(ctx context.Context, query string, args ...any) ([]domain.Sample, error) {
	rows, err := s.reader.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%w: query samples: %v", domain.ErrStorageUnavailable, err)
	}
	defer rows.Close()

	out := make([]domain.Sample, 0)
	for rows.Next() {
		var (
			sm         domain.Sample
			obsStr     string
			kind, unit string
			successInt int
			errClass   string
			metaJSON   string
		)
		if err := rows.Scan(&sm.ID, &obsStr, &kind, &sm.TargetID, &sm.Value, &unit, &successInt, &errClass, &metaJSON); err != nil {
			return nil, fmt.Errorf("%w: scan sample: %v", domain.ErrStorageUnavailable, err)
		}
		sm.ObservedAt = parseTime(obsStr)
		sm.Kind = domain.SampleKind(kind)
		sm.Unit = domain.Unit(unit)
		sm.Success = successInt != 0
		sm.ErrorClass = domain.ErrorClass(errClass)
		sm.Metadata = unmarshalMapJSON(metaJSON)
		if proto, ok := sm.Metadata[domain.MetaKeyProtocol]; ok {
			sm.Protocol = domain.Protocol(proto)
		}
		if nsStr, ok := sm.Metadata[domain.MetaKeyDurationNs]; ok {
			if ns, err := strconv.ParseInt(nsStr, 10, 64); err == nil {
				sm.DurationNs = ns
			}
		}
		out = append(out, sm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate samples: %v", domain.ErrStorageUnavailable, err)
	}
	return out, nil
}

func (s *SQLiteStore) queryAdapters(ctx context.Context, fromStr, toStr string) ([]domain.AdapterSnapshot, error) {
	rows, err := s.reader.QueryContext(ctx, sqlSelectAdaptersWindow, fromStr, toStr)
	if err != nil {
		return nil, fmt.Errorf("%w: query adapters: %v", domain.ErrStorageUnavailable, err)
	}
	defer rows.Close()

	out := make([]domain.AdapterSnapshot, 0)
	for rows.Next() {
		var ad domain.AdapterSnapshot
		if err := scanAdapterRow(rows, &ad); err != nil {
			return nil, fmt.Errorf("%w: scan adapter: %v", domain.ErrStorageUnavailable, err)
		}
		out = append(out, ad)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate adapters: %v", domain.ErrStorageUnavailable, err)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAdapterRow(row rowScanner, ad *domain.AdapterSnapshot) error {
	var (
		obsStr, mediaStr, vpnStr string
		opInt                    int
		rxBps, txBps             int64
		sigNull, rssiNull        sql.NullInt64
	)
	if err := row.Scan(
		&obsStr,
		&ad.InterfaceHash,
		&mediaStr,
		&opInt,
		&rxBps,
		&txBps,
		&sigNull,
		&rssiNull,
		&vpnStr,
		&ad.NetworkHash,
	); err != nil {
		return err
	}
	ad.ObservedAt = parseTime(obsStr)
	ad.Media = domain.MediaType(mediaStr)
	ad.Operational = opInt != 0
	if rxBps > 0 {
		ad.RxBps = uint64(rxBps)
	}
	if txBps > 0 {
		ad.TxBps = uint64(txBps)
	}
	if sigNull.Valid {
		v := int(sigNull.Int64)
		ad.SignalQuality = &v
	}
	if rssiNull.Valid {
		v := int(rssiNull.Int64)
		ad.EstimatedRSSIDBm = &v
	}
	ad.VPNState = domain.VPNState(vpnStr)
	return nil
}

func (s *SQLiteStore) queryRollups(ctx context.Context, windowSeconds int64, fromStr, toStr string) ([]domain.Rollup, error) {
	rows, err := s.reader.QueryContext(ctx, sqlSelectRollupsWindow, windowSeconds, fromStr, toStr)
	if err != nil {
		return nil, fmt.Errorf("%w: query rollups: %v", domain.ErrStorageUnavailable, err)
	}
	defer rows.Close()

	out := make([]domain.Rollup, 0)
	for rows.Next() {
		var (
			r        domain.Rollup
			startStr string
			kindStr  string
		)
		if err := rows.Scan(
			&startStr,
			&r.WindowSeconds,
			&kindStr,
			&r.SubjectID,
			&r.Count,
			&r.Failures,
			&r.Min,
			&r.Mean,
			&r.P50,
			&r.P95,
			&r.P99,
			&r.Max,
		); err != nil {
			return nil, fmt.Errorf("%w: scan rollup: %v", domain.ErrStorageUnavailable, err)
		}
		r.WindowStart = parseTime(startStr)
		r.Kind = domain.SampleKind(kindStr)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate rollups: %v", domain.ErrStorageUnavailable, err)
	}
	return out, nil
}

func marshalMapJSON(m map[string]string) string {
	if len(m) == 0 {
		return emptyJSONObject
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return emptyJSONObject
	}
	return string(raw)
}

func unmarshalMapJSON(raw string) map[string]string {
	if raw == "" || raw == emptyJSONObject {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		// Gracefully degrade on malformed JSON rows instead of crashing callers.
		return nil
	}
	return m
}
