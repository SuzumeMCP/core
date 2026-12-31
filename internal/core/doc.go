// Package core is the L3 use-case gateway (core.App): service wiring,
// transaction boundaries and the entry-point-independent API that every HTTP
// entry and the Console socket call.
//
// It must stay transport independent: it never imports net/http (enforced by
// scripts/check-arch.sh). Dependencies: L0-L2.
// PR-01 registers the package layout only; the implementation lands from PR-03.
package core
