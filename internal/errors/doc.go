// Package errors is the L0 single source of truth for the 146 SuzumeMCP error
// codes: catalog.json (embedded), the typed Error value, HTTP response and
// WWW-Authenticate conversion, the JSON-RPC mapping, and the public JSON
// generator.
//
// Dependencies: platform only (L0); every layer may import it.
// PR-01 registers the package layout only; the implementation lands in PR-04.
package errors
