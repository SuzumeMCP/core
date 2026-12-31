package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"

	"github.com/SuzumeMCP/server/internal/store/migrations"
)

// Migration is one forward-only schema migration: SQL from
// internal/store/migrations/NNNN_name.sql.
type Migration struct {
	// Version is the monotonically increasing migration number (1, 2, ...).
	Version int64
	// Name is the short description from the file name (NNNN_name.sql).
	Name string
	// SQL is the migration script, executed as one transaction together with
	// every other pending migration.
	SQL string
}

// checksum is the lowercase hex SHA-256 of the migration SQL file contents,
// stored in schema_migrations.checksum.
func (m Migration) checksum() string {
	sum := sha256.Sum256([]byte(m.SQL))
	return hex.EncodeToString(sum[:])
}

// migrationFileRe matches NNNN_short_description.sql.
var migrationFileRe = regexp.MustCompile(`^([0-9]{4})_([a-z0-9_]+)\.sql$`)

// AppliedMigration describes one migration recorded in schema_migrations.
type AppliedMigration struct {
	Version   int64
	Name      string
	AppliedAt int64
}

// MigrateResult reports what Migrate/MigrateWith did.
type MigrateResult struct {
	// PreviousVersion is the schema version before this run (0 for an empty database).
	PreviousVersion int64
	// CurrentVersion is the schema version after this run.
	CurrentVersion int64
	// Applied lists the migrations applied by this run (empty when up to date).
	Applied []AppliedMigration
	// BackupPath is the pre-migration backup file
	// (<data_dir>/suzumemcp.db.pre-migrate-v<N>, N = CurrentVersion), or ""
	// when there was nothing to back up (a brand-new empty database).
	BackupPath string
}

// createSchemaMigrationsSQL mirrors docs/suzumemcp-server-implementation-plan.md
// §2.2. The runner creates the bookkeeping table before the first migration so
// it can record applied versions; 0001_init.sql repeats it with IF NOT EXISTS.
const createSchemaMigrationsSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  checksum   TEXT NOT NULL,
  applied_at INTEGER NOT NULL
)`

// loadMigrations reads every NNNN_name.sql file from fsys and validates that
// the versions form a gap-free sequence starting at 1.
func loadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migration directory: %w", err)
	}
	list := make([]Migration, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		m := migrationFileRe.FindStringSubmatch(name)
		if m == nil {
			return nil, fmt.Errorf("migration file %q does not match NNNN_name.sql", name)
		}
		// Four decimal digits: bounded to [0, 9999] by ParseInt's bitSize.
		v, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil || v < 1 {
			return nil, fmt.Errorf("migration file %q has an invalid version", name)
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", name, err)
		}
		list = append(list, Migration{Version: v, Name: m[2], SQL: string(data)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Version < list[j].Version })
	if err := validateMigrationList(list); err != nil {
		return nil, err
	}
	return list, nil
}

// validateMigrationList requires a non-empty, strictly increasing list whose
// versions are exactly 1..len(list).
func validateMigrationList(list []Migration) error {
	if len(list) == 0 {
		return fmt.Errorf("no migrations provided")
	}
	for i, m := range list {
		want := int64(i) + 1
		if m.Version != want {
			return fmt.Errorf("migration versions must be a gap-free sequence starting at 1: got v%d at position %d", m.Version, i)
		}
		if m.Name == "" {
			return fmt.Errorf("migration v%d has no name", m.Version)
		}
		if len(m.SQL) == 0 {
			return fmt.Errorf("migration v%d (%s) has no SQL", m.Version, m.Name)
		}
	}
	return nil
}

var (
	embeddedOnce sync.Once
	embeddedList []Migration
	embeddedErr  error
)

// EmbeddedMigrations returns the migrations embedded in the binary
// (internal/store/migrations/*.sql), validated and ordered by version.
func EmbeddedMigrations() ([]Migration, error) {
	embeddedOnce.Do(func() {
		embeddedList, embeddedErr = loadMigrations(migrations.FS)
	})
	if embeddedErr != nil {
		return nil, embeddedErr
	}
	out := make([]Migration, len(embeddedList))
	copy(out, embeddedList)
	return out, nil
}

// Migrate applies every pending embedded migration. Before pending migrations
// are applied to an existing database it writes a consistent backup to
// <data_dir>/suzumemcp.db.pre-migrate-v<N> (N = the schema version being
// applied) using VACUUM INTO.
//
// Already-applied migrations are verified against the embedded SQL (name and
// SHA-256 checksum): if a single checksum differs, or the database is at a
// version this binary does not know, Migrate refuses with
// KindChecksumMismatch / KindMigration and changes nothing.
func (s *Store) Migrate(ctx context.Context) (MigrateResult, error) {
	list, err := EmbeddedMigrations()
	if err != nil {
		return MigrateResult{}, wrapStoreErr(KindMigration, "load embedded migrations", err)
	}
	return s.MigrateWith(ctx, list)
}

// MigrateWith is Migrate with an explicit migration list (used by tests to
// exercise upgrades and failures). The list must be gap-free from version 1.
// All pending migrations are applied in a single transaction, so a failure in
// any of them rolls the database back to the version it had before the call.
func (s *Store) MigrateWith(ctx context.Context, list []Migration) (MigrateResult, error) {
	if err := validateMigrationList(list); err != nil {
		return MigrateResult{}, wrapStoreErr(KindMigration, "invalid migration list", err)
	}
	// Count pre-existing schema objects before creating schema_migrations so a
	// brand-new empty database is not backed up.
	var preObjects int64
	if err := s.write.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`).Scan(&preObjects); err != nil {
		return MigrateResult{}, convertError("inspect schema", err)
	}
	if _, err := s.write.ExecContext(ctx, createSchemaMigrationsSQL); err != nil {
		return MigrateResult{}, convertError("ensure schema_migrations", err)
	}
	applied, err := s.appliedMigrations(ctx)
	if err != nil {
		return MigrateResult{}, err
	}
	if err := verifyApplied(applied, list); err != nil {
		return MigrateResult{}, err
	}

	var prev int64
	if len(applied) > 0 {
		prev = applied[len(applied)-1].Version
	}
	current := list[len(list)-1].Version
	res := MigrateResult{PreviousVersion: prev, CurrentVersion: prev}
	if len(applied) == len(list) {
		return res, nil
	}
	res.CurrentVersion = current

	// Back up an existing database before changing its schema.
	if prev > 0 || preObjects > 0 {
		backupPath, err := s.backupBeforeMigrate(ctx, current)
		if err != nil {
			return MigrateResult{}, err
		}
		res.BackupPath = backupPath
	}

	// Apply under BEGIN IMMEDIATE, re-reading schema_migrations inside the
	// transaction: if another process migrated while this one waited for the
	// write lock, there is nothing left to do instead of re-applying SQL.
	appliedNow := make([]AppliedMigration, 0, len(list)-len(applied))
	applyErr := s.WithImmediateTx(ctx, func(tx *Tx) error {
		appliedNow = appliedNow[:0]
		appliedTx, aerr := appliedMigrationsQ(ctx, tx.q)
		if aerr != nil {
			return aerr
		}
		if verr := verifyApplied(appliedTx, list); verr != nil {
			return verr
		}
		if len(appliedTx) > 0 {
			res.PreviousVersion = appliedTx[len(appliedTx)-1].Version
		}
		for _, m := range list[len(appliedTx):] {
			if _, err := tx.q.ExecContext(ctx, m.SQL); err != nil {
				return wrapStoreErr(KindMigration, fmt.Sprintf("apply migration %04d_%s", m.Version, m.Name), convertError("exec migration", err))
			}
			now := s.clock.Now().Unix()
			if _, err := tx.q.ExecContext(ctx,
				`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`,
				m.Version, m.Name, m.checksum(), now); err != nil {
				return wrapStoreErr(KindMigration, fmt.Sprintf("record migration %04d_%s", m.Version, m.Name), convertError("insert schema_migrations", err))
			}
			appliedNow = append(appliedNow, AppliedMigration{Version: m.Version, Name: m.Name, AppliedAt: now})
		}
		return nil
	})
	if applyErr != nil {
		return MigrateResult{}, applyErr
	}
	res.Applied = appliedNow
	return res, nil
}

type appliedMigration struct {
	Version   int64
	Name      string
	Checksum  string
	AppliedAt int64
}

// appliedMigrations reads schema_migrations ordered by version.
func (s *Store) appliedMigrations(ctx context.Context) ([]appliedMigration, error) {
	return appliedMigrationsQ(ctx, s.write)
}

// appliedMigrationsQ reads schema_migrations ordered by version using q (the
// write pool or an open transaction).
func appliedMigrationsQ(ctx context.Context, q querier) ([]appliedMigration, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, convertError("read schema_migrations", err)
	}
	defer rows.Close()
	var out []appliedMigration
	for rows.Next() {
		var a appliedMigration
		if err := rows.Scan(&a.Version, &a.Name, &a.Checksum, &a.AppliedAt); err != nil {
			return nil, convertError("scan schema_migrations", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate schema_migrations", err)
	}
	return out, nil
}

// verifyApplied checks that every applied migration matches the embedded list
// (prefix of the list, same name, same SHA-256 checksum).
func verifyApplied(applied []appliedMigration, list []Migration) error {
	for i, a := range applied {
		if i >= len(list) {
			return wrapStoreErr(KindMigration,
				fmt.Sprintf("database schema version %d is newer than this binary supports (latest embedded is v%d)", a.Version, list[len(list)-1].Version), nil)
		}
		want := list[i]
		if a.Version != want.Version {
			return wrapStoreErr(KindMigration,
				fmt.Sprintf("applied migration v%d does not match embedded migration v%d (gap or unknown version)", a.Version, want.Version), nil)
		}
		if a.Name != want.Name {
			return wrapStoreErr(KindChecksumMismatch,
				fmt.Sprintf("migration v%d name mismatch: applied %q, embedded %q", a.Version, a.Name, want.Name), nil)
		}
		if a.Checksum != want.checksum() {
			return wrapStoreErr(KindChecksumMismatch,
				fmt.Sprintf("migration v%d (%s) checksum mismatch: applied SQL differs from the embedded migration", a.Version, want.Name), nil)
		}
	}
	return nil
}

// backupBeforeMigrate writes a consistent snapshot of the current database to
// <data_dir>/suzumemcp.db.pre-migrate-v<target> via VACUUM INTO (which reads
// the WAL content too), then atomically installs it over any previous backup
// of the same target version. The temporary file is removed on failure.
func (s *Store) backupBeforeMigrate(ctx context.Context, target int64) (string, error) {
	backupPath := filepath.Join(s.dir, DBFileName+fmt.Sprintf(backupSuffixFormat, target))
	suffix, err := randomHex(8)
	if err != nil {
		return "", wrapStoreErr(KindIO, "prepare migration backup", err)
	}
	tmpPath := backupPath + ".tmp-" + suffix
	// VACUUM INTO takes a bound filename parameter; tmpPath is built only from
	// the cleaned data directory, a constant suffix and random hex.
	if _, err := s.write.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", wrapStoreErr(KindIO, "backup database before migration", convertError("vacuum into", err))
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return "", wrapStoreErr(KindIO, "set migration backup permissions", err)
	}
	if err := os.Rename(tmpPath, backupPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", wrapStoreErr(KindIO, "install migration backup", err)
	}
	return backupPath, nil
}

// randomHex returns n random bytes as lowercase hex (n is a small constant at
// every call site; bounded here as well).
func randomHex(n int) (string, error) {
	if n <= 0 || n > 64 {
		return "", fmt.Errorf("invalid random byte count %d", n)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
