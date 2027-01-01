// Package consoleentry is the L4 entry package for /console/v0/*: Console
// authentication and every Console management API.
//
// PR-07 implements the Console authentication foundation: the authentication
// middleware, the passwordless login route (WebAuthn, TOTP fallback, P-256
// device keys with DPoP or RFC 9421), logout, reauth, me, credential listing
// and enrollment/removal with last-credential protection, plus the common
// 404/405 handling inherited from internal/httpapi.
//
// Allowed internal imports: L0, core, httpapi, internal/consoleauth.
package consoleentry
