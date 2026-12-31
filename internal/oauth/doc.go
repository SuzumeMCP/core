// Package oauth is the L2 OAuth domain: clients (pre-registered, DCR, CIMD),
// the authorization request state machine with the 8-digit code, waiting
// cookie, authorization codes, opaque access/refresh tokens, PKCE S256, DPoP,
// audience separation, and DCR approval_required.
//
// Dependencies: store, crypto, config, ratelimit (L0-L1).
// PR-01 registers the package layout only; the implementation lands in
// PR-06 and PR-08.
package oauth
