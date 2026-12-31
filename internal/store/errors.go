package store

import (
	"context"
	stderrors "errors"
	"fmt"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// ErrorKind classifies every failure returned by the store layer. Later PRs
// (PR-04 and the domain packages) map these kinds onto the public error
// catalog; the store itself never invents a public error code.
type ErrorKind string

const (
	// KindConstraint is a SQLite constraint violation (UNIQUE, CHECK, NOT NULL,
	// FOREIGN KEY, TRIGGER); Error.Constraint says which.
	KindConstraint ErrorKind = "constraint"
	// KindBusy means SQLite reported SQLITE_BUSY / SQLITE_LOCKED even after
	// the busy timeout elapsed.
	KindBusy ErrorKind = "busy"
	// KindConflict means an operation was refused because state already exists
	// (for example calling InitKeysAndSecrets on a database that already has
	// server keys or server secrets).
	KindConflict ErrorKind = "conflict"
	// KindNotFound means a requested row does not exist.
	KindNotFound ErrorKind = "not_found"
	// KindNotInitialized means the database has no server keys/secrets yet
	// (`suzumemcp init` has not been run).
	KindNotInitialized ErrorKind = "not_initialized"
	// KindKeyIntegrity means a stored server key or secret failed decryption or
	// consistency verification (tampered, truncated or mismatched row).
	KindKeyIntegrity ErrorKind = "key_integrity"
	// KindMigration means applying a migration failed and was rolled back.
	KindMigration ErrorKind = "migration"
	// KindChecksumMismatch means an already-applied migration's checksum (or
	// name) does not match the embedded migration SQL.
	KindChecksumMismatch ErrorKind = "checksum_mismatch"
	// KindInvalid means an argument was rejected before touching SQLite.
	KindInvalid ErrorKind = "invalid"
	// KindIO means a filesystem operation around the database failed
	// (data directory, backup file, ...).
	KindIO ErrorKind = "io"
	// KindInternal is any other database failure.
	KindInternal ErrorKind = "internal"
)

// ConstraintKind names the SQLite constraint that rejected a write.
type ConstraintKind string

const (
	ConstraintUnique     ConstraintKind = "UNIQUE"
	ConstraintPrimaryKey ConstraintKind = "PRIMARY_KEY"
	ConstraintCheck      ConstraintKind = "CHECK"
	ConstraintNotNull    ConstraintKind = "NOT_NULL"
	ConstraintForeignKey ConstraintKind = "FOREIGN_KEY"
	ConstraintTrigger    ConstraintKind = "TRIGGER"
	ConstraintOther      ConstraintKind = "OTHER"
)

// Error is the typed error returned by internal/store.
//
// Detail is a fixed, caller-supplied description (for example "insert
// server_keys"); it never contains bound SQL values or secret material. Err
// keeps the underlying cause for errors.Is / errors.As.
type Error struct {
	Kind       ErrorKind
	Constraint ConstraintKind
	Detail     string
	Err        error
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var msg string
	switch {
	case e.Kind == KindConstraint && e.Constraint != "":
		msg = fmt.Sprintf("store: constraint violation (%s)", e.Constraint)
	case e.Detail != "":
		msg = fmt.Sprintf("store: %s: %s", e.Kind, e.Detail)
	default:
		msg = fmt.Sprintf("store: %s", e.Kind)
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns the underlying cause.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// KindOf returns the ErrorKind of err, or "" when err is not a store error.
func KindOf(err error) ErrorKind {
	var e *Error
	if stderrors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// IsKind reports whether err is a store error of kind k.
func IsKind(err error, k ErrorKind) bool { return KindOf(err) == k }

// storeErr builds a *Error with a message-safe detail.
func storeErr(kind ErrorKind, detail string) *Error {
	return &Error{Kind: kind, Detail: detail}
}

func wrapStoreErr(kind ErrorKind, detail string, err error) *Error {
	return &Error{Kind: kind, Detail: detail, Err: err}
}

// convertError turns a database/sql (SQLite) error into a typed *Error.
// Context cancellation errors and already-typed store errors pass through.
func convertError(op string, err error) error {
	if err == nil {
		return nil
	}
	if stderrors.Is(err, context.Canceled) || stderrors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var already *Error
	if stderrors.As(err, &already) {
		return err
	}
	var se *sqlite.Error
	if stderrors.As(err, &se) {
		code := se.Code()
		primary := code & 0xff
		switch primary {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return &Error{Kind: KindBusy, Detail: op, Err: err}
		case sqlite3.SQLITE_CONSTRAINT:
			return &Error{Kind: KindConstraint, Constraint: constraintKind(code), Detail: op, Err: err}
		case sqlite3.SQLITE_READONLY:
			return &Error{Kind: KindIO, Detail: op + " (read-only database)", Err: err}
		case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
			return &Error{Kind: KindInternal, Detail: op + " (corrupt database)", Err: err}
		case sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL, sqlite3.SQLITE_CANTOPEN:
			return &Error{Kind: KindIO, Detail: op, Err: err}
		}
	}
	return &Error{Kind: KindInternal, Detail: op, Err: err}
}

// constraintKind maps an extended SQLITE_CONSTRAINT code to a ConstraintKind.
func constraintKind(extended int) ConstraintKind {
	switch extended {
	case sqlite3.SQLITE_CONSTRAINT_UNIQUE:
		return ConstraintUnique
	case sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY, sqlite3.SQLITE_CONSTRAINT_ROWID:
		return ConstraintPrimaryKey
	case sqlite3.SQLITE_CONSTRAINT_CHECK:
		return ConstraintCheck
	case sqlite3.SQLITE_CONSTRAINT_NOTNULL:
		return ConstraintNotNull
	case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
		return ConstraintForeignKey
	case sqlite3.SQLITE_CONSTRAINT_TRIGGER:
		return ConstraintTrigger
	default:
		return ConstraintOther
	}
}
