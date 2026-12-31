// Package store is the L1 persistence layer: SQLite opening (WAL, PRAGMAs,
// one rw connection plus an ro pool), the embedded migration runner,
// WithTx/WithImmediateTx, and every domain repository.
//
// It is the ONLY package allowed to import database/sql or a SQLite driver
// (enforced by scripts/check-arch.sh): SQL lives here and nowhere else.
// Dependencies: platform, errors, crypto (L0).
// PR-01 registers the package layout only; the implementation lands from PR-03.
package store
