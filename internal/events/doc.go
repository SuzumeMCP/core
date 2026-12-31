// Package events is the L2 event registry: per-transaction seq allocation,
// stream_epoch and retention windows, long-poll waiting, the Console SSE hub,
// and cursor/resync semantics.
//
// Dependencies: store (L0-L1).
// PR-01 registers the package layout only; the implementation lands in PR-14.
package events
