package store

import (
	"context"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

// Rollup bucket intervals and retention thresholds.
const (
	Rollup1MinSeconds        int64 = 60
	Rollup15MinSeconds       int64 = 900
	RawRollupCutoff                = 24 * time.Hour
	MaxRawSamplesPerSnapshot       = 50000
)

// Store defines the persistence contract required by the aggregator, analyzer, and API.
type Store interface {
	Append(ctx context.Context, batch domain.Batch) error
	Snapshot(ctx context.Context, from, to time.Time) (domain.Snapshot, error)
	Latest(ctx context.Context) (domain.LatestState, error)
	SaveDiagnosis(ctx context.Context, report domain.Report) error
	ListDiagnoses(ctx context.Context, limit int) ([]domain.Report, error)
	ListEvents(ctx context.Context, from, to time.Time, limit int) ([]domain.Event, error)
	RunRetention(ctx context.Context, now time.Time, retention time.Duration, chunkSize int) (int64, error)
	ComputeRollups(ctx context.Context, from, to time.Time, windowSeconds int64) (int, error)
	CheckWritable(ctx context.Context) error
	CheckpointTruncate(ctx context.Context) error
	Close() error
}
