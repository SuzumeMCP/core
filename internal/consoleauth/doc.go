// Package consoleauth is the L2 fully passwordless Console authentication
// domain: WebAuthn, TOTP, P-256 device keys (DPoP / RFC 9421), __Host-
// session cookies with CSRF/Origin checks, single-use reauth, and last-
// credential protection.
//
// Dependencies: store, crypto, ratelimit (L0-L1).
// PR-01 registers the package layout only; the implementation lands in PR-07.
package consoleauth
