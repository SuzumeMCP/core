package store

import (
	"context"
	"database/sql"

	"github.com/SuzumeMCP/server/internal/platform"
)

// DomainTx is a write transaction handle for a trusted domain package that
// owns its own constant SQL text (PR-12: internal/jobs keeps every job-queue
// statement inside internal/jobs so the "only internal/jobs inserts jobs"
// static check holds while database/sql stays confined to internal/store).
//
// A DomainTx is only created by Store.WithDomainTx, runs on the single write
// connection under BEGIN IMMEDIATE (the same discipline as WithImmediateTx)
// and converts SQLite failures into the typed *store.Error kinds. Callers
// must pass constant query strings with bound parameters, never SQL assembled
// from request input.
type DomainTx struct {
	q     querier
	clock platform.Clock
	done  bool
}

// WithDomainTx runs fn inside a BEGIN IMMEDIATE transaction and exposes the
// typed DomainTx handle. The callback error is returned unchanged after a
// rollback; a nil error commits. Like WithImmediateTx it uses the single
// write connection, so fn must not call any Store write method.
func (s *Store) WithDomainTx(ctx context.Context, fn func(tx *DomainTx) error) (err error) {
	if fn == nil {
		return storeErr(KindInvalid, "WithDomainTx requires a callback")
	}
	conn, err := s.write.Conn(ctx)
	if err != nil {
		return convertError("acquire write connection", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return convertError("begin immediate domain transaction", err)
	}
	tx := &DomainTx{q: conn, clock: s.clock}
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
		return convertError("commit domain transaction", err)
	}
	finished = true
	tx.done = true
	return nil
}

func (t *DomainTx) active() error {
	if t == nil || t.q == nil || t.done {
		return storeErr(KindInvalid, "domain transaction is no longer active")
	}
	return nil
}

// Exec runs one parameterized statement and returns the affected row count.
func (t *DomainTx) Exec(ctx context.Context, query string, args ...any) (int64, error) {
	if err := t.active(); err != nil {
		return 0, err
	}
	res, err := t.q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, convertError("domain exec", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// Query runs a parameterized query and calls fn once per row with a scan
// function that binds the row into the given destinations.
func (t *DomainTx) Query(ctx context.Context, query string, args []any, fn func(scan func(dest ...any) error) error) error {
	if err := t.active(); err != nil {
		return err
	}
	rows, err := t.q.QueryContext(ctx, query, args...)
	if err != nil {
		return convertError("domain query", err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows.Scan); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return convertError("iterate domain query", err)
	}
	return nil
}

// QueryRow scans at most one row into dest. It returns found=false when the
// query produced no row.
func (t *DomainTx) QueryRow(ctx context.Context, query string, args []any, dest ...any) (bool, error) {
	if err := t.active(); err != nil {
		return false, err
	}
	row := t.q.QueryRowContext(ctx, query, args...)
	if err := row.Scan(dest...); err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, convertError("domain query row", err)
	}
	return true, nil
}
