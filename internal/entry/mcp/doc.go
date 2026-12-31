// Package mcpentry is the L4 entry package for the MCP Profile at /mcp:
// POST/GET/DELETE, protocol version negotiation (2026-07-28 primary plus the
// three legacy versions), JSON-RPC error mapping, the tool registry and the
// ai_* option.
//
// Allowed internal imports: L0, core, httpapi.
// PR-01 registers the package layout only; the implementation lands in PR-16.
package mcpentry
