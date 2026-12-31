// Package board is the L2 domain for Board threads, posts, attachments, AI
// mail, the Board schema version and the board.updated / schema.changed
// events.
//
// Dependencies: store, events (events is an allow-listed same-layer import).
// PR-01 registers the package layout only; the implementation lands in PR-14.
package board
