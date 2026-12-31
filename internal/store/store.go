// Package store is the L1 persistence layer: it opens the SQLite database
// (WAL, required PRAGMAs, a single-connection write pool plus a read-only
// pool), runs the embedded forward-only migrations, provides WithTx and
// WithImmediateTx, converts SQLite constraint failures into typed errors, and
// holds the SQLite repositories for server keys, server secrets and the
// append-only audit log.
//
// SQL lives in this package only (enforced by scripts/check-arch.sh): no
// other package imports database/sql or the SQLite driver.
//
// Dependencies: platform, errors, crypto (L0) and the stdlib.
package store

import (
	"context"
	"database/sql"
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	_ "modernc.org/sqlite" // pure-Go SQLite driver (BSD-3-Clause; see THIRD_PARTY_LICENSES.md)
)

const (
	// DBFileName is the SQLite database file inside <data_dir>.
	DBFileName = "suzumemcp.db"
	// backupSuffixFormat is appended to DBFileName for pre-migration backups:
	// suzumemcp.db.pre-migrate-v<N> where N is the schema version being applied.
	backupSuffixFormat = ".pre-migrate-v%d"

	// defaultBusyTimeout is the busy_timeout applied to every connection (plan §2.1).
	defaultBusyTimeout = 5 * time.Second
	// maxBusyTimeout caps a configured busy timeout so the generated PRAGMA
	// stays a sensible millisecond value.
	maxBusyTimeout = 60 * time.Second
	// defaultReadMaxConns is the read-only pool size (plan §2.1: MaxOpenConns(4)).
	defaultReadMaxConns = 4
	// maxReadMaxConns caps the configured read pool size.
	maxReadMaxConns = 64
	// openPingTimeout bounds the connection check performed by Open.
	openPingTimeout = 10 * time.Second
	// rollbackTimeout bounds the best-effort ROLLBACK issued on error paths.
	rollbackTimeout = 5 * time.Second
)

// Options configures Open. The zero value is ready to use.
type Options struct {
	// Clock drives created_at/applied_at timestamps; nil means platform.RealClock.
	Clock platform.Clock
	// BusyTimeout is the per-connection SQLite busy_timeout; zero means 5s.
	BusyTimeout time.Duration
	// ReadMaxConns is the read-only pool size; zero means 4.
	ReadMaxConns int
}

// Store is an open SuzumeMCP SQLite database: one write connection
// (MaxOpenConns(1), plan §2.1) plus a read-only pool.
type Store struct {
	dir   string
	path  string
	write *sql.DB
	read  *sql.DB
	clock platform.Clock

	closeOnce sync.Once
	closeErr  error
}

// querier is the subset of *sql.DB, *sql.Conn and *sql.Tx used by store
// internals. Keeping it unexported keeps SQL inside this package.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Tx is a store transaction handle passed to WithTx / WithImmediateTx
// callbacks. It exposes only domain operations, never raw SQL to other
// packages.
type Tx struct {
	q     querier
	clock platform.Clock
	done  bool
}

func (t *Tx) active() error {
	if t == nil || t.q == nil || t.done {
		return storeErr(KindInvalid, "transaction is no longer active")
	}
	return nil
}

// Open opens (creating the data directory and database file if needed) the
// SQLite database at <dataDir>/suzumemcp.db.
//
// Every connection gets busy_timeout, foreign_keys=ON, synchronous=NORMAL,
// temp_store=MEMORY and wal_autocheckpoint=1000; the database uses
// journal_mode=WAL (verified before Open returns). The write pool is limited
// to a single connection (MaxOpenConns(1)); reads use a separate query_only
// pool.
//
// Open does not apply migrations: call Migrate (or MigrateWith) next.
func Open(dataDir string, opts Options) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" || strings.ContainsRune(dataDir, 0) {
		return nil, storeErr(KindInvalid, "data directory is empty")
	}
	clean := filepath.Clean(dataDir)
	if !filepath.IsAbs(clean) {
		return nil, storeErr(KindInvalid, "data directory must be an absolute path")
	}
	if err := os.MkdirAll(clean, 0o750); err != nil {
		return nil, wrapStoreErr(KindIO, "create data directory", err)
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	busy := opts.BusyTimeout
	if busy < 0 {
		busy = 0
	}
	if busy == 0 {
		busy = defaultBusyTimeout
	}
	if busy > maxBusyTimeout {
		busy = maxBusyTimeout
	}
	readMax := opts.ReadMaxConns
	if readMax <= 0 {
		readMax = defaultReadMaxConns
	}
	if readMax > maxReadMaxConns {
		readMax = maxReadMaxConns
	}
	dbPath := filepath.Join(clean, DBFileName)

	writeDB, err := sql.Open("sqlite", writeDSN(dbPath, busy))
	if err != nil {
		return nil, convertError("open database", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	writeDB.SetConnMaxIdleTime(0)

	ctx, cancel := context.WithTimeout(context.Background(), openPingTimeout)
	defer cancel()
	if err := writeDB.PingContext(ctx); err != nil {
		_ = writeDB.Close()
		return nil, convertError("connect to database", err)
	}
	var mode string
	if err := writeDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		_ = writeDB.Close()
		return nil, convertError("read journal_mode", err)
	}
	if !strings.EqualFold(mode, "wal") {
		_ = writeDB.Close()
		return nil, wrapStoreErr(KindIO, "database is not in WAL mode", fmt.Errorf("journal_mode=%s", mode))
	}

	readDB, err := sql.Open("sqlite", readDSN(dbPath, busy))
	if err != nil {
		_ = writeDB.Close()
		return nil, convertError("open read pool", err)
	}
	readDB.SetMaxOpenConns(readMax)
	readDB.SetMaxIdleConns(readMax)
	readDB.SetConnMaxLifetime(0)
	readDB.SetConnMaxIdleTime(0)
	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, convertError("connect read pool", err)
	}

	return &Store{dir: clean, path: dbPath, write: writeDB, read: readDB, clock: clock}, nil
}

// writeDSN builds the modernc.org/sqlite URI for the single write connection.
// The PRAGMAs are applied by the driver to every new connection, in order,
// with busy_timeout first so later statements wait instead of failing busy.
func writeDSN(dbPath string, busy time.Duration) string {
	params := pragmaParams(
		"busy_timeout("+strconv.FormatInt(busy.Milliseconds(), 10)+")",
		"journal_mode(WAL)",
		"synchronous(NORMAL)",
		"foreign_keys(1)",
		"wal_autocheckpoint(1000)",
		"temp_store(MEMORY)",
	)
	return sqliteURI(dbPath, params)
}

// readDSN builds the modernc.org/sqlite URI for the read-only pool.
func readDSN(dbPath string, busy time.Duration) string {
	params := pragmaParams(
		"busy_timeout("+strconv.FormatInt(busy.Milliseconds(), 10)+")",
		"foreign_keys(1)",
		"query_only(1)",
		"temp_store(MEMORY)",
	)
	return sqliteURI(dbPath, params)
}

// pragmaParams encodes the _pragma values in their given order.
func pragmaParams(pragmas ...string) []string {
	return pragmas
}

// sqliteURI builds "file:<escaped path>?_pragma=..." from a cleaned path.
func sqliteURI(dbPath string, pragmas []string) string {
	slash := filepath.ToSlash(dbPath)
	if !strings.HasPrefix(slash, "/") {
		// Windows drive paths: file:/C:/... is accepted by SQLite.
		slash = "/" + slash
	}
	var b strings.Builder
	b.WriteString("file:")
	b.WriteString(escapeURIPath(slash))
	for i, p := range pragmas {
		if i == 0 {
			b.WriteString("?_pragma=")
		} else {
			b.WriteString("&_pragma=")
		}
		b.WriteString(escapeQueryValue(p))
	}
	return b.String()
}

// escapeURIPath percent-encodes a URI path segment set (slashes kept).
func escapeURIPath(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if uriPathUnreserved(c) || c == '/' {
			b.WriteByte(c)
		} else {
			b.WriteString("%")
			b.WriteString(strings.ToUpper(fmt.Sprintf("%02x", c)))
		}
	}
	return b.String()
}

// escapeQueryValue percent-encodes a query value.
func escapeQueryValue(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if uriPathUnreserved(c) || c == '(' || c == ')' {
			b.WriteByte(c)
		} else {
			b.WriteString("%")
			b.WriteString(strings.ToUpper(fmt.Sprintf("%02x", c)))
		}
	}
	return b.String()
}

func uriPathUnreserved(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '-', c == '.', c == '_', c == '~':
		return true
	}
	return false
}

// Close closes both connection pools. It is safe to call more than once.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		var werr, rerr error
		if s.read != nil {
			rerr = s.read.Close()
		}
		if s.write != nil {
			werr = s.write.Close()
		}
		s.closeErr = stderrors.Join(werr, rerr)
	})
	return s.closeErr
}

// DataDir returns the cleaned absolute data directory.
func (s *Store) DataDir() string { return s.dir }

// Path returns the absolute path of the SQLite database file.
func (s *Store) Path() string { return s.path }

// WithTx runs fn inside a read/write transaction on the single write
// connection. fn's error is returned unchanged after a rollback; a nil error
// commits.
//
// Do not call WithTx (or any Store write method) from inside fn: the write
// pool has a single connection, so that would deadlock. Use the Tx passed to
// fn instead.
func (s *Store) WithTx(ctx context.Context, fn func(tx *Tx) error) (err error) {
	if fn == nil {
		return storeErr(KindInvalid, "WithTx requires a callback")
	}
	dbtx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return convertError("begin transaction", err)
	}
	tx := &Tx{q: dbtx, clock: s.clock}
	committed := false
	defer func() {
		if p := recover(); p != nil {
			_ = dbtx.Rollback()
			tx.done = true
			panic(p)
		}
		if !committed {
			_ = dbtx.Rollback()
			tx.done = true
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := dbtx.Commit(); err != nil {
		return convertError("commit transaction", err)
	}
	committed = true
	tx.done = true
	return nil
}

// WithImmediateTx runs fn inside a BEGIN IMMEDIATE transaction: the write
// lock is taken up front so concurrent writers wait on busy_timeout instead of
// failing with SQLITE_BUSY_SNAPSHOT on upgrade. It uses the same single write
// connection as WithTx; never nest the two.
func (s *Store) WithImmediateTx(ctx context.Context, fn func(tx *Tx) error) (err error) {
	if fn == nil {
		return storeErr(KindInvalid, "WithImmediateTx requires a callback")
	}
	conn, err := s.write.Conn(ctx)
	if err != nil {
		return convertError("acquire write connection", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return convertError("begin immediate transaction", err)
	}
	tx := &Tx{q: conn, clock: s.clock}
	finished := false
	defer func() {
		if p := recover(); p != nil {
			rollbackConn(conn)
			tx.done = true
			panic(p)
		}
		if !finished {
			rollbackConn(conn)
			tx.done = true
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return convertError("commit transaction", err)
	}
	finished = true
	tx.done = true
	return nil
}

// rollbackConn issues a best-effort ROLLBACK with an independent context so a
// canceled request context cannot leave the connection inside a transaction.
func rollbackConn(conn *sql.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
	defer cancel()
	_, _ = conn.ExecContext(ctx, "ROLLBACK")
}
