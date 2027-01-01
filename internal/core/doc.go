// Package core is the L3 use-case gateway (core.App): service wiring,
// transaction boundaries and the entry-point-independent API that every HTTP
// entry and the Console socket call.
//
// It must stay transport independent: it never imports net/http (enforced by
// scripts/check-arch.sh). Dependencies: L0-L2.
//
// Both the Console HTTP API (internal/entry/console) and the local Console
// socket (internal/consoleipc) call the same use cases here, so state
// transitions and audit records stay identical across transports.
package core
