// Package errors is the L0 single source of truth for SuzumeMCP error codes.
//
// PR-02 provides the minimal typed foundation used by the configuration
// loader: the typed Error value {code, name, layer, http_status, retryable,
// detail, location} and the CO_CFG101 INVALID_CONFIG definition. PR-04 replaces
// the hand-written entries with the embedded 146-code single source
// (catalog.json), the HTTP/JSON-RPC converters, WWW-Authenticate generation and
// the public JSON generator.
//
// Dependencies: standard library only (plan §1.3 rule 5: internal/errors may
// depend on internal/platform and nothing else among internal packages); every
// layer may import it.
package errors
