// Package httpapi is the L4 HTTP transport shell: the single http.ServeMux
// assembly, the middleware chain of implementation-plan §1.6, HTTP error
// responses, WWW-Authenticate, Deprecation/Sunset, security headers, the
// pre-signature body limit, trusted-proxy IP resolution, request IDs and
// panic recovery.
//
// Dependencies: errors, platform, config (L0) and itself only; domain logic
// is reached through internal/core in the entry packages.
//
// Middleware order (implementation-plan §1.6, outermost first):
//
//  1. PanicRecover          panic -> 500 SV_SYS902, never a secret
//  2. RequestID             server-generated X-Request-ID + redacted access log
//  3. PreSignatureBodyLimit route-specific body limit applied before any auth
//  4. DeprecationSunset     profile lifecycle (Deprecation/Sunset headers, 410 SV_REQ303)
//  5. SecurityHeaders       Cache-Control: no-store, nosniff, per-profile policy
//  6. ProfileGate           experimental.enabled two-stage gate (403 SV_AUT204)
//  7. TrustedProxyIP        platform.ProxyTrust decides the real client IP
//
// The router is built on http.ServeMux: literal path segments take priority
// over {wildcard} segments (Go 1.22+ ServeMux semantics). Undefined routes
// answer 404 SV_REQ301 and a known route called with an unsupported method
// answers 405 SV_REQ302 with an Allow header; both are JSON error objects from
// the 146-code catalog.
package httpapi
