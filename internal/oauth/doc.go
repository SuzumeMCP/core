// Package oauth is the L2 OAuth domain: clients (pre-registered, DCR, CIMD),
// the authorization request state machine with the 8-digit code, the waiting
// cookie, authorization codes, opaque access/refresh tokens, PKCE S256, DPoP
// (RFC 9449), audience separation (RFC 8707) and DCR approval_required.
//
// All tokens are opaque (CSPRNG 256 bit) and stored only as SHA-256 hashes.
// The audience of a token is always one of mcp|api|board|console; DCR and
// CIMD clients can never receive aud=console.
//
// Dependencies: store (L1), crypto, config, ratelimit (L0).
package oauth
