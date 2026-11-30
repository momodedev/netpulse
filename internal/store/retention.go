package store

import (
	"context"
	"fmt"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

type retentionTarget struct {
	table      string
	timeColumn string
	deleteSQL  string
}

var retentionTargets = []retentionTarget{
	{
		table:      "samples",
		timeColumn: "observed_at",
		deleteSQL:  `DELETE FROM samples WHERE rowid IN (SELECT rowid FROM samples WHERE observed_at < ? LIMIT ?)`,
	},
	{
		table:      "adapter_snapshots",
		timeColumn: "observed_at",
		deleteSQL:  `DELETE FROM adapter_snapshots WHERE rowid IN (SELECT rowid FROM adapter_snapshots WHERE observed_at < ? LIMIT ?)`,
	},
	{
		table:      "events",
		timeColumn: "occurred_at",
		deleteSQL:  `DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE occurred_at < ? LIMIT ?)`,
	},
	{
		table:      "rollups",
		timeColumn: "window_start",
		deleteSQL:  `DELETE FROM rollups WHERE rowid IN (SELECT rowid FROM rollups WHERE window_start < ? LIMIT ?)`,
	},
	{
		table:      "diagnoses",
		timeColumn: "created_at",
		deleteSQL:  `DELETE FROM diagnoses WHERE rowid IN (SELECT rowid FROM diagnoses WHERE created_at < ? LIMIT ?)`,
	},
}

// RunRetention deletes records older than now-retention in bounded chunks without running VACUUM,
// then triggers a truncate WAL checkpoint.
func (s *SQLiteStore) RunRetention(ctx context.Context, now time.Time, retention time.Duration, chunkSize int) (int64, error) {
	if retention <= 0 {
		return 0, fmt.Errorf("%w: retention must be positive", domain.ErrInvalidParameter)
	}
	if chunkSize <= 0 {
		chunkSize = 1000
	}
	cutoffStr := formatTime(now.UTC().Add(-retention))
	var totalDeleted int64

	for _, target := range retentionTargets {
		for {
			if err := ctx.Err(); err != nil {
				return totalDeleted, err
			}
			deleted, err := s.deleteChunk(ctx, target.deleteSQL, cutoffStr, chunkSize)
			if err != nil {
				return totalDeleted, err
			}
			totalDeleted += deleted
			if deleted < int64(chunkSize) {
				break
			}
		}
	}

	if err := s.CheckpointTruncate(ctx); err != nil {
		return totalDeleted, err
	}
	return totalDeleted, nil
}

func (s *SQLiteStore) deleteChunk(ctx context.Context, query, cutoff string, chunkSize int) (int64, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.writer.ExecContext(ctx, query, cutoff, chunkSize)
	if err != nil {
		return 0, fmt.Errorf("%w: retention delete: %v", domain.ErrStorageUnavailable, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("%w: retention rows affected: %v", domain.ErrStorageUnavailable, err)
	}
	return n, nil
}
