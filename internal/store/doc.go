// Package store is the L1 persistence layer: it opens the SQLite database,
// runs the embedded forward-only migrations, provides transaction helpers,
// converts SQLite constraint failures into typed errors, and holds the SQL
// repositories for server keys, server secrets and the append-only audit log.
//
// It is the ONLY package allowed to import database/sql or a SQLite driver
// (enforced by scripts/check-arch.sh): SQL lives here and nowhere else.
//
// # Driver
//
// database/sql with the pure-Go modernc.org/sqlite driver (BSD-3-Clause), so
// CGO_ENABLED=0 builds work for linux/amd64, linux/arm64 and windows/amd64.
//
// # Open
//
// Open(dataDir, opts) stores the database at <dataDir>/suzumemcp.db and applies
// per-connection PRAGMAs through the DSN (plan §2.1):
//
//	busy_timeout(5000)  journal_mode(WAL)  synchronous(NORMAL)
//	foreign_keys(ON)    wal_autocheckpoint(1000)  temp_store(MEMORY)
//
// The write pool is limited to a single connection (MaxOpenConns(1), the
// single-writer model); reads use a separate query_only pool (MaxOpenConns(4)).
// Open verifies journal_mode=WAL before returning. It does not migrate: call
// Migrate or MigrateWith next.
//
// # Transactions
//
//   - WithTx(ctx, fn): BEGIN (deferred) … COMMIT; fn's error rolls back and is
//     returned unchanged; panics roll back and re-panic.
//   - WithImmediateTx(ctx, fn): BEGIN IMMEDIATE, taking the write lock up
//     front so concurrent writers wait on busy_timeout instead of failing on a
//     read→write upgrade.
//
// Both use the single write connection: do not call a Store write method from
// inside a transaction callback; use the *Tx handle passed to fn.
//
// # Migrations
//
// SQL files live in internal/store/migrations/NNNN_name.sql and are embedded
// with go:embed. schema_migrations (version, name, checksum, applied_at)
// records what ran; checksum is the SHA-256 hex of the SQL file contents.
// Migrations are forward-only: there are no down migrations.
//
// Migrate verifies every applied row against the embedded list (name and
// checksum). A single mismatch, or a database newer than the binary, refuses
// to start (KindChecksumMismatch / KindMigration) and changes nothing. All
// pending migrations are applied in ONE transaction: if any statement fails,
// every pending migration rolls back together. Before pending migrations touch
// an existing database, VACUUM INTO writes a consistent snapshot (including
// WAL content) to <dataDir>/suzumemcp.db.pre-migrate-v<N>, where N is the
// schema version being applied. A brand-new empty database is not backed up.
//
// # Server keys and secrets
//
// InitKeysAndSecrets generates the three initial server keys
// (snp_server_ed25519, snp_server_p256, e2ee_p256) and the four server_secrets
// exactly once (BEGIN IMMEDIATE); if any server_keys or server_secrets row
// exists it fails with KindConflict and changes nothing.
// Private keys are wrapped as AES-256-GCM(KEK, PKCS#8) with AAD
// "purpose|key_id|kek_version"; server secrets use AAD "server_secrets|name".
//
// LoadAndVerifyKeys decrypts every active key and verifies it byte for byte
// against its stored SPKI public key and key id; all three initial purposes
// are required. ActiveServerKey does the same for one purpose (used by serve
// for snp_server_p256). LoadAndVerifySecrets does the same for the four 32-byte
// server secrets. None of them ever generates, rotates or repairs material: a
// tampered, truncated or missing value fails with KindKeyIntegrity (or
// KindNotInitialized before init).
//
// # Errors
//
// Failures are *store.Error values classified by ErrorKind (and ConstraintKind
// for constraint violations). Public error codes arrive with PR-04; the store
// does not invent catalog codes. Error text never includes bound SQL values or
// secret material.
//
// Dependencies: platform, crypto (L0) and the stdlib.
package store
