package httpapi

import (
	"net/http"
	"strings"
)

// SecurityPolicy is the set of response security headers applied to every
// response of one Profile. Empty fields are not sent.
type SecurityPolicy struct {
	CacheControl              string
	ContentTypeOptions        string
	ReferrerPolicy            string
	FrameOptions              string
	ContentSecurityPolicy     string
	PermissionsPolicy         string
	CrossOriginOpenerPolicy   string
	CrossOriginResourcePolicy string
}

// DefaultSecurityPolicy is the policy for discovery, MCP, API and Board
// responses: JSON-only documents that must never be cached (tokens and codes
// travel through the API) and must not be framed or sniffed.
func DefaultSecurityPolicy() SecurityPolicy {
	return SecurityPolicy{
		CacheControl:          "no-store",
		ContentTypeOptions:    "nosniff",
		ReferrerPolicy:        "no-referrer",
		FrameOptions:          "DENY",
		ContentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'",
	}
}

// SecurityPolicyFor returns the policy of p. The Console Profile is the
// browser-facing surface (console-web is served same-origin), so it receives a
// tighter, self-only CSP with an explicit Permissions-Policy and
// Cross-Origin-Opener-Policy in addition to the common no-store/nosniff rules.
// Every other Profile (and the empty Profile outside /mcp etc.) uses
// DefaultSecurityPolicy.
//
// Handlers may override any of these headers after the middleware has set
// them (for example an SSE stream sets Cache-Control: no-cache).
func SecurityPolicyFor(p ProfileID) SecurityPolicy {
	pol := DefaultSecurityPolicy()
	if p == ProfileConsole {
		pol.ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
		pol.PermissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=()"
		pol.CrossOriginOpenerPolicy = "same-origin"
	}
	return pol
}

// SecurityPolicyForPath returns the policy for a request path. The public
// share surface /f/{token} always carries the six mandatory headers
// (Cache-Control no-store, nosniff, CSP sandbox, Referrer-Policy no-referrer,
// X-Frame-Options DENY, Cross-Origin-Resource-Policy same-origin) including
// on errors, 404 and 405; read-only WebDAV /dav/ always carries nosniff and
// CSP sandbox.
func SecurityPolicyForPath(path string) SecurityPolicy {
	if p := ProfileOfPath(path); p != "" {
		return SecurityPolicyFor(p)
	}
	if path == "/f" || strings.HasPrefix(path, "/f/") {
		return SecurityPolicy{
			CacheControl:              "no-store",
			ContentTypeOptions:        "nosniff",
			ReferrerPolicy:            "no-referrer",
			FrameOptions:              "DENY",
			ContentSecurityPolicy:     "sandbox",
			CrossOriginResourcePolicy: "same-origin",
		}
	}
	if path == "/dav" || strings.HasPrefix(path, "/dav/") {
		return SecurityPolicy{
			ContentTypeOptions:    "nosniff",
			ContentSecurityPolicy: "sandbox",
		}
	}
	return DefaultSecurityPolicy()
}

// setSecurityHeaders writes pol into h.
func setSecurityHeaders(h http.Header, pol SecurityPolicy) {
	if pol.CacheControl != "" {
		h.Set("Cache-Control", pol.CacheControl)
	}
	if pol.ContentTypeOptions != "" {
		h.Set("X-Content-Type-Options", pol.ContentTypeOptions)
	}
	if pol.ReferrerPolicy != "" {
		h.Set("Referrer-Policy", pol.ReferrerPolicy)
	}
	if pol.FrameOptions != "" {
		h.Set("X-Frame-Options", pol.FrameOptions)
	}
	if pol.ContentSecurityPolicy != "" {
		h.Set("Content-Security-Policy", pol.ContentSecurityPolicy)
	}
	if pol.PermissionsPolicy != "" {
		h.Set("Permissions-Policy", pol.PermissionsPolicy)
	}
	if pol.CrossOriginOpenerPolicy != "" {
		h.Set("Cross-Origin-Opener-Policy", pol.CrossOriginOpenerPolicy)
	}
	if pol.CrossOriginResourcePolicy != "" {
		h.Set("Cross-Origin-Resource-Policy", pol.CrossOriginResourcePolicy)
	}
}

// securityHeaders is middleware 5 of §1.6: it applies the SecurityPolicy of
// the request's Profile before the handler runs. Because the handler runs
// afterwards it can still overwrite a header when a route needs a different
// value.
func securityHeaders() middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			setSecurityHeaders(w.Header(), SecurityPolicyForPath(r.URL.Path))
			next.ServeHTTP(w, r)
		})
	}
}
