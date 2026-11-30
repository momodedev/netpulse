package store

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
	"github.com/netpulse/netpulse-win/migrations"
)

const (
	sqlEnsureMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`
	sqlSelectAppliedVersions = `SELECT version FROM schema_migrations`
	sqlInsertMigration       = `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`
	migrationExtension       = ".sql"
)

// Migrate applies all embedded SQL migrations in lexical order inside transactions.
func (s *SQLiteStore) Migrate(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if _, err := s.writer.ExecContext(ctx, sqlEnsureMigrationsTable); err != nil {
		return fmt.Errorf("%w: ensure schema_migrations: %v", domain.ErrStorageUnavailable, err)
	}

	applied, err := s.appliedMigrations(ctx)
	if err != nil {
		return err
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("%w: read embedded migrations: %v", domain.ErrStorageUnavailable, err)
	}

	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), migrationExtension) {
			files = append(files, entry.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		version := strings.TrimSuffix(path.Base(name), migrationExtension)
		if applied[version] {
			continue
		}
		rawSQL, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			return fmt.Errorf("%w: read migration %s: %v", domain.ErrStorageUnavailable, name, err)
		}
		tx, err := s.writer.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("%w: begin migration %s: %v", domain.ErrStorageUnavailable, version, err)
		}
		if _, err := tx.ExecContext(ctx, string(rawSQL)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("%w: exec migration %s: %v", domain.ErrStorageUnavailable, version, err)
		}
		if _, err := tx.ExecContext(ctx, sqlInsertMigration, version, formatTime(time.Now().UTC())); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("%w: record migration %s: %v", domain.ErrStorageUnavailable, version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("%w: commit migration %s: %v", domain.ErrStorageUnavailable, version, err)
		}
	}
	return nil
}

func (s *SQLiteStore) appliedMigrations(ctx context.Context) (map[string]bool, error) {
	rows, err := s.writer.QueryContext(ctx, sqlSelectAppliedVersions)
	if err != nil {
		return nil, fmt.Errorf("%w: query schema_migrations: %v", domain.ErrStorageUnavailable, err)
	}
	defer rows.Close()

	applied := make(map[string]bool)
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("%w: scan schema_migrations: %v", domain.ErrStorageUnavailable, err)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate schema_migrations: %v", domain.ErrStorageUnavailable, err)
	}
	return applied, nil
}
