// Package consoleipc is the L4 local Console IPC server:
// /run/suzumemcp/console.sock (mode 0600, SO_PEERCRED uid check) and the
// local admin operations that delegate to the same core use cases as the
// Console API (admin recover, OAuth code approve, DCR pending/approve/deny).
//
// Dependencies: core, consoleauth, oauth (L0-L3).
// PR-01 registers the package layout only; the implementation lands in PR-09.
package consoleipc
