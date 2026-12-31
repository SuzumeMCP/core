package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func openMigratedStore(t *testing.T) *Store {
	t.Helper()
	st := openTestStore(t)
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return st
}

// txExec runs a raw test statement inside tx and converts the SQLite error
// the same way store repository methods do.
func txExec(ctx context.Context, tx *Tx, query string, args ...any) error {
	_, err := tx.q.ExecContext(ctx, query, args...)
	return convertError("test exec", err)
}

func TestOpenRejectsInvalidDataDir(t *testing.T) {
	for _, dir := range []string{"", "   ", "relative/dir", "a\x00b"} {
		if _, err := Open(dir, Options{}); !IsKind(err, KindInvalid) {
			t.Errorf("Open(%q) error = %v, want KindInvalid", dir, err)
		}
	}
}

func TestOpenCreatesDatabaseAndAppliesPragmas(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if got, want := st.Path(), filepath.Join(dir, DBFileName); got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
	if _, err := os.Stat(st.Path()); err != nil {
		t.Fatalf("database file was not created: %v", err)
	}
	if st.DataDir() != dir {
		t.Errorf("DataDir() = %q, want %q", st.DataDir(), dir)
	}
	ctx := context.Background()

	// journal_mode persists in the database file.
	var mode string
	if err := st.write.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Errorf("journal_mode = %q, want wal", mode)
	}

	// Write connection PRAGMAs.
	var fk, sync, tempStore int
	var busy int64
	if err := st.write.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Errorf("write foreign_keys = %d, want 1", fk)
	}
	if err := st.write.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busy != 5000 {
		t.Errorf("busy_timeout = %d, want 5000", busy)
	}
	if err := st.write.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync); err != nil {
		t.Fatalf("PRAGMA synchronous: %v", err)
	}
	if sync != 1 { // 1 = NORMAL
		t.Errorf("synchronous = %d, want 1 (NORMAL)", sync)
	}
	if err := st.write.QueryRowContext(ctx, "PRAGMA temp_store").Scan(&tempStore); err != nil {
		t.Fatalf("PRAGMA temp_store: %v", err)
	}
	if tempStore != 2 { // 2 = MEMORY
		t.Errorf("temp_store = %d, want 2 (MEMORY)", tempStore)
	}

	// Pool sizes: single writer connection (plan §2.1) and 4 read connections.
	if got := st.write.Stats().MaxOpenConnections; got != 1 {
		t.Errorf("write pool MaxOpenConnections = %d, want 1", got)
	}
	if got := st.read.Stats().MaxOpenConnections; got != defaultReadMaxConns {
		t.Errorf("read pool MaxOpenConnections = %d, want %d", got, defaultReadMaxConns)
	}

	// Read pool: foreign_keys=ON and query_only=ON.
	var roFK, queryOnly int
	if err := st.read.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&roFK); err != nil {
		t.Fatalf("read PRAGMA foreign_keys: %v", err)
	}
	if roFK != 1 {
		t.Errorf("read foreign_keys = %d, want 1", roFK)
	}
	if err := st.read.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil {
		t.Fatalf("read PRAGMA query_only: %v", err)
	}
	if queryOnly != 1 {
		t.Errorf("read query_only = %d, want 1", queryOnly)
	}
	if _, err := st.read.ExecContext(ctx, `INSERT INTO server_state (key, value, updated_at) VALUES ('x','y',1)`); err == nil {
		t.Errorf("read pool accepted a write; query_only is not enforced")
	}
}

func TestOpenOptionsClampAndClock(t *testing.T) {
	dir := t.TempDir()
	fake := platform.NewFakeClock(time.Unix(1700000000, 0))
	st, err := Open(dir, Options{Clock: fake, BusyTimeout: 200 * time.Millisecond, ReadMaxConns: 2})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	var busy int64
	if err := st.write.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busy != 200 {
		t.Errorf("busy_timeout = %d, want 200", busy)
	}
	if got := st.read.Stats().MaxOpenConnections; got != 2 {
		t.Errorf("read pool MaxOpenConnections = %d, want 2", got)
	}
	// Values above the cap are clamped instead of producing a huge PRAGMA.
	st2, err := Open(t.TempDir(), Options{BusyTimeout: 24 * time.Hour, ReadMaxConns: 10000})
	if err != nil {
		t.Fatalf("Open clamped: %v", err)
	}
	defer st2.Close()
	if err := st2.write.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busy != maxBusyTimeout.Milliseconds() {
		t.Errorf("clamped busy_timeout = %d, want %d", busy, maxBusyTimeout.Milliseconds())
	}
	if got := st2.read.Stats().MaxOpenConnections; got != maxReadMaxConns {
		t.Errorf("clamped read pool = %d, want %d", got, maxReadMaxConns)
	}
}

func TestWithTxCommitRollbackAndPanic(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	if err := st.WithTx(ctx, func(tx *Tx) error {
		return txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('committed','1',10)`)
	}); err != nil {
		t.Fatalf("WithTx commit: %v", err)
	}
	var count int
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_state WHERE key = 'committed'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("committed row count = %d, err = %v", count, err)
	}

	boom := errors.New("boom")
	if err := st.WithTx(ctx, func(tx *Tx) error {
		if err := txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('rolledback','1',10)`); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("WithTx rollback error = %v, want boom unchanged", err)
	}
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_state WHERE key = 'rolledback'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled back row count = %d, err = %v", count, err)
	}

	func() {
		defer func() {
			if rec := recover(); rec == nil {
				t.Errorf("WithTx did not re-panic")
			}
		}()
		_ = st.WithTx(ctx, func(tx *Tx) error {
			if err := txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('panicked','1',10)`); err != nil {
				return err
			}
			panic("kaboom")
		})
	}()
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_state WHERE key = 'panicked'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("panicked row count = %d, err = %v", count, err)
	}
}

func TestWithImmediateTxCommitRollbackAndInactiveHandle(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	var escaped *Tx
	if err := st.WithImmediateTx(ctx, func(tx *Tx) error {
		escaped = tx
		return txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('imm','1',11)`)
	}); err != nil {
		t.Fatalf("WithImmediateTx commit: %v", err)
	}
	// A Tx handle must not work after its transaction finished.
	if _, err := escaped.AppendAuditLog(ctx, AuditLog{ActorType: AuditActorSystem, Action: "x", Outcome: AuditOutcomeSuccess}); !IsKind(err, KindInvalid) {
		t.Errorf("finished Tx.AppendAuditLog error = %v, want KindInvalid", err)
	}
	if _, err := escaped.InitKeysAndSecrets(ctx, nil, time.Unix(100, 0)); !IsKind(err, KindInvalid) {
		t.Errorf("finished Tx.InitKeysAndSecrets error = %v, want KindInvalid", err)
	}

	boom := errors.New("stop")
	if err := st.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('imm2','1',11)`); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("WithImmediateTx rollback error = %v, want boom", err)
	}
	var count int
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_state WHERE key = 'imm2'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled back immediate row count = %d err = %v", count, err)
	}

	if err := st.WithTx(ctx, nil); !IsKind(err, KindInvalid) {
		t.Errorf("WithTx(nil) error = %v", err)
	}
	if err := st.WithImmediateTx(ctx, nil); !IsKind(err, KindInvalid) {
		t.Errorf("WithImmediateTx(nil) error = %v", err)
	}
}

func TestConstraintViolationIsTyped(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	// PRIMARY KEY (server_state.key)
	err := st.WithTx(ctx, func(tx *Tx) error {
		if err := txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('dup','a',1)`); err != nil {
			return err
		}
		return txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('dup','b',1)`)
	})
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintPrimaryKey {
		t.Errorf("duplicate PK error = %#v, want Constraint PRIMARY_KEY", err)
	}

	// UNIQUE partial index ux_server_keys_active
	err = st.WithTx(ctx, func(tx *Tx) error {
		if err := txExec(ctx, tx,
			`INSERT INTO server_keys (key_id, purpose, alg, public_key, status, created_at) VALUES ('k1','e2ee_p256','ECDSA_P256',X'00','active',1)`); err != nil {
			return err
		}
		return txExec(ctx, tx,
			`INSERT INTO server_keys (key_id, purpose, alg, public_key, status, created_at) VALUES ('k2','e2ee_p256','ECDSA_P256',X'00','active',1)`)
	})
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintUnique {
		t.Errorf("duplicate active purpose error = %#v, want Constraint UNIQUE", err)
	}

	// CHECK constraint
	err = st.WithTx(ctx, func(tx *Tx) error {
		return txExec(ctx, tx,
			`INSERT INTO server_keys (key_id, purpose, alg, public_key, status, created_at) VALUES ('k3','bogus','Ed25519',X'00','active',1)`)
	})
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintCheck {
		t.Errorf("CHECK violation error = %#v, want Constraint CHECK", err)
	}

	// NOT NULL constraint
	err = st.WithTx(ctx, func(tx *Tx) error {
		return txExec(ctx, tx, `INSERT INTO server_state (key, value, updated_at) VALUES ('nullval', NULL, 1)`)
	})
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintNotNull {
		t.Errorf("NOT NULL violation error = %#v, want Constraint NOT_NULL", err)
	}

	// FOREIGN KEY constraint (foreign_keys=ON must be active on this connection)
	err = st.WithTx(ctx, func(tx *Tx) error {
		if err := txExec(ctx, tx, `CREATE TABLE fk_probe (id INTEGER PRIMARY KEY, parent TEXT NOT NULL REFERENCES server_state(key))`); err != nil {
			return err
		}
		return txExec(ctx, tx, `INSERT INTO fk_probe (id, parent) VALUES (1, 'missing-parent')`)
	})
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintForeignKey {
		t.Errorf("FOREIGN KEY violation error = %#v, want Constraint FOREIGN_KEY", err)
	}
}

func TestConvertErrorBusyAndInternal(t *testing.T) {
	if got := convertError("op", context.Canceled); !errors.Is(got, context.Canceled) {
		t.Errorf("context.Canceled should pass through, got %v", got)
	}
	existing := storeErr(KindConflict, "already")
	if got := convertError("op", existing); got != existing {
		t.Errorf("typed store error should pass through unchanged")
	}
	wrapped := convertError("op", errors.New("plain failure"))
	if !IsKind(wrapped, KindInternal) {
		t.Errorf("plain error kind = %q, want internal", KindOf(wrapped))
	}
}
