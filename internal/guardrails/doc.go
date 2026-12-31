// Package guardrails is the L2 domain for the guardrails, settings,
// experimental_features and mcp_aliases documents (ETag optimistic locking,
// If-Match required) and their validation.
//
// Dependencies: store, config (L0-L1).
// PR-01 registers the package layout only; the implementation lands in PR-11.
package guardrails
