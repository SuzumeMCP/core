// Package audit is the L2 append-only audit log writer: it validates entries,
// redacts secrets from detail_json and appends rows to audit_logs through
// internal/store.
//
// audit_logs is append-only at the database level as well: the SQLite
// triggers audit_logs_no_update and audit_logs_no_delete ABORT every UPDATE
// and DELETE (migration 0001_init.sql). This package only ever INSERTs.
//
// Record(ctx, appender, entry) accepts either *store.Store or *store.Tx, so an
// audit row can join the transaction of the action it records. Entry.Action
// must be in the action-type registry defined here (PR-03 registers
// server.key.created; later PRs add their actions). Secrets never reach
// detail_json: RedactDetail replaces values whose key matches
// platform.IsSensitiveKey (tokens, secrets, private keys, cookies, codes,
// passwords, …) and every []byte value with "[REDACTED]" before serialising.
//
// Search/query helpers arrive with the Console audit API in a later PR; the
// store currently exposes ListAuditLogs for read-back.
//
// Dependencies: store (L1), platform (L0).
package audit
