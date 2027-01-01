// Package board is the L2 domain for Board threads, posts, attachments, AI
// mail, the Board schema version and the board.updated / mail.received /
// schema.changed events.
//
// Every write commits the domain row and its event in one transaction
// (events.Service.PublishTx on the same store.DomainTx), so an event is never
// visible without its row and vice versa. Authorization runs through the
// single authz.Engine.Evaluate path; a denial is BO_AUT201 BOARD_ACCESS_DENIED.
//
// Dependencies: store, events, authz (same-layer imports are allow-listed in
// scripts/check-arch.sh), platform, errors (L0).
package board
