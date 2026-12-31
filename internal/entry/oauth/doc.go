// Package oauthentry is the L4 entry package for the OAuth endpoints:
// GET /authorize, GET /authorize/status, POST /token, POST /register and
// POST /revoke.
//
// Allowed internal imports: L0, core, httpapi, internal/oauth.
// PR-01 registers the package layout only; the implementation lands in PR-06.
package oauthentry
