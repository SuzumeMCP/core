// Package httpapi is the L4 HTTP transport shell: the single http.ServeMux
// assembly, the middleware chain of implementation-plan §1.6, HTTP error
// responses, WWW-Authenticate, Deprecation/Sunset, security headers, the
// pre-signature body limit, trusted-proxy IP resolution, request IDs and
// panic recovery.
//
// Dependencies: errors, platform, config (L0) and itself only; domain logic
// is reached through internal/core in the entry packages.
// PR-01 registers the package layout only; the implementation lands in PR-05.
package httpapi
