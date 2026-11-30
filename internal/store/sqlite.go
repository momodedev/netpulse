package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
	_ "modernc.org/sqlite"
)

const (
	sqliteDriverName      = "sqlite"
	sqliteURIScheme       = "file"
	defaultReaderConns    = 4
	writerMaxOpenConns    = 1
	timestampFormatSQLite = time.RFC3339Nano
	emptyJSONObject       = "{}"
	pragmaJournalModeWAL  = "PRAGMA journal_mode=WAL"
	pragmaForeignKeysOn   = "PRAGMA foreign_keys=ON"
	pragmaSynchronousNorm = "PRAGMA synchronous=NORMAL"
	pragmaCheckpointPass  = "PRAGMA wal_checkpoint(PASSIVE)"
	pragmaCheckpointTrunc = "PRAGMA wal_checkpoint(TRUNCATE)"
	pragmaQuickWriteCheck = "CREATE TEMP TABLE IF NOT EXISTS _netpulse_ready_check (id INTEGER)"
	queryParamPragma      = "_pragma"
)

// Options configures SQLiteStore creation.
type Options struct {
	Path        string
	BusyTimeout time.Duration
}

// SQLiteStore implements Store backed by local SQLite in WAL mode with a single writer.
type SQLiteStore struct {
	writer   *sql.DB
	reader   *sql.DB
	writeMu  sync.Mutex
	migrated bool
}

// Open initializes a SQLiteStore, creates parent directories if needed, enables WAL mode
// and foreign keys, and applies embedded schema migrations.
func Open(ctx context.Context, opts Options) (*SQLiteStore, error) {
	if opts.Path == "" {
		return nil, fmt.Errorf("%w: empty database path", domain.ErrStorageUnavailable)
	}
	cleanPath := filepath.Clean(opts.Path)
	dir := filepath.Dir(cleanPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("%w: create db dir: %v", domain.ErrStorageUnavailable, err)
		}
	}

	busyMs := opts.BusyTimeout.Milliseconds()
	if busyMs <= 0 {
		busyMs = (5 * time.Second).Milliseconds()
	}

	dsn := buildSQLiteDSN(cleanPath, busyMs)

	writer, err := sql.Open(sqliteDriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("%w: open writer: %v", domain.ErrStorageUnavailable, err)
	}
	writer.SetMaxOpenConns(writerMaxOpenConns)
	writer.SetMaxIdleConns(writerMaxOpenConns)

	if err := configureConnection(ctx, writer, busyMs); err != nil {
		_ = writer.Close()
		return nil, err
	}

	reader, err := sql.Open(sqliteDriverName, dsn)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("%w: open reader: %v", domain.ErrStorageUnavailable, err)
	}
	reader.SetMaxOpenConns(defaultReaderConns)
	reader.SetMaxIdleConns(defaultReaderConns)

	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("%w: ping reader: %v", domain.ErrStorageUnavailable, err)
	}

	s := &SQLiteStore{
		writer: writer,
		reader: reader,
	}
	if err := s.Migrate(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	s.migrated = true
	return s, nil
}

func buildSQLiteDSN(cleanPath string, busyMs int64) string {
	// Use url.URL + url.Values instead of raw string concatenation.
	q := url.Values{}
	q.Add(queryParamPragma, "journal_mode(WAL)")
	q.Add(queryParamPragma, "foreign_keys(ON)")
	q.Add(queryParamPragma, "synchronous(NORMAL)")
	q.Add(queryParamPragma, "busy_timeout("+strconv.FormatInt(busyMs, 10)+")")

	u := url.URL{
		Scheme:   sqliteURIScheme,
		Opaque:   filepath.ToSlash(cleanPath),
		RawQuery: q.Encode(),
	}
	return u.String()
}

func configureConnection(ctx context.Context, db *sql.DB, busyMs int64) error {
	pragmas := []string{
		pragmaJournalModeWAL,
		pragmaForeignKeysOn,
		pragmaSynchronousNorm,
		fmt.Sprintf("PRAGMA busy_timeout=%d", busyMs),
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("%w: exec %s: %v", domain.ErrStorageUnavailable, p, err)
		}
	}
	return nil
}

// CheckWritable verifies that migrations have run and the writer connection can execute DDL/DML.
func (s *SQLiteStore) CheckWritable(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if !s.migrated {
		return fmt.Errorf("%w: migrations incomplete", domain.ErrStorageUnavailable)
	}
	if _, err := s.writer.ExecContext(ctx, pragmaQuickWriteCheck); err != nil {
		return fmt.Errorf("%w: write check failed: %v", domain.ErrStorageUnavailable, err)
	}
	return nil
}

// CheckpointPassive runs a non-blocking passive WAL checkpoint after batch writes.
func (s *SQLiteStore) CheckpointPassive(ctx context.Context) error {
	_, err := s.writer.ExecContext(ctx, pragmaCheckpointPass)
	if err != nil {
		return fmt.Errorf("%w: passive checkpoint: %v", domain.ErrStorageUnavailable, err)
	}
	return nil
}

// CheckpointTruncate runs a truncate WAL checkpoint during low activity or shutdown.
func (s *SQLiteStore) CheckpointTruncate(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.writer.ExecContext(ctx, pragmaCheckpointTrunc)
	if err != nil {
		return fmt.Errorf("%w: truncate checkpoint: %v", domain.ErrStorageUnavailable, err)
	}
	return nil
}

// Vacuum runs an explicit maintenance VACUUM. Never call this on the probe path.
func (s *SQLiteStore) Vacuum(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if _, err := s.writer.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("%w: vacuum: %v", domain.ErrStorageUnavailable, err)
	}
	return nil
}

// Close checkpoints the WAL and closes reader and writer database handles.
func (s *SQLiteStore) Close() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var firstErr error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.writer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = s.writer.ExecContext(ctx, pragmaCheckpointTrunc)
		cancel()
		if err := s.writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timestampFormatSQLite)
}

func parseTime(raw string) time.Time {
	if t, err := time.Parse(timestampFormatSQLite, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
