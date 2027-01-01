// Package events is the L2 event registry: per-transaction seq allocation,
// stream_epoch and retention windows, long-poll waiting, the Console SSE hub,
// and cursor/resync semantics.
//
// Every event is stored in the events table and delivered in the common
// envelope {seq, stream_epoch, type, created_at, data} (implementation-plan
// §4.2). seq is allocated inside the caller's write transaction from
// stream_state.last_seq + 1, so concurrent writers never produce gaps or
// duplicates. Waiters (long-poll and SSE) are woken only after the
// transaction commits (via store.DomainTx.AfterCommit).
//
// Dependencies: store (L1), platform, errors (L0).
package events
