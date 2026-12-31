package discovery

import (
	"errors"
	"net/http"
	"strings"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

// Discovery route paths (docs/suzumemcp-spec-v0.1.md §2.1).
const (
	// PathWellKnown is GET /.well-known/suzume-mcp (index only).
	PathWellKnown = "/.well-known/suzume-mcp"
	// PathSuzumeNode is GET /.well-known/suzume-node (SNP discovery, static part).
	PathSuzumeNode = "/.well-known/suzume-node"
	// PathOAuthProtectedResource is the common RFC 9728 metadata document.
	PathOAuthProtectedResource = "/.well-known/oauth-protected-resource"
	// PathOAuthAuthorizationServer is the RFC 8414 authorization server metadata.
	PathOAuthAuthorizationServer = "/.well-known/oauth-authorization-server"
	// PathProfileManifest is GET /profiles/{id}/profile.json.
	PathProfileManifest = "/profiles/{id}/profile.json"
	// PathProfileErrors is GET /profiles/{id}/errors.json.
	PathProfileErrors = "/profiles/{id}/errors.json"
	// PathErrorsSV is GET /errors/sv.json (58 Server common codes).
	PathErrorsSV = "/errors/sv.json"
	// PathErrorsNP is GET /errors/np.json (55 SNP wrapped codes).
	PathErrorsNP = "/errors/np.json"
	// PathMeta is GET /api/v0/meta.
	PathMeta = "/api/v0/meta"
)

// BuildInfo is the server build identity shown in GET /api/v0/meta and
// /.well-known/suzume-mcp. cmd/suzumemcp passes its ldflags version/commit;
// empty fields fall back to the documented defaults (version 0.1.0, commit
// 0000000, build_time 2026-12-31T00:00:00Z).
type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

// DefaultBuildInfo returns the documented example build identity.
func DefaultBuildInfo() BuildInfo {
	return BuildInfo{
		Version:   "0.1.0",
		Commit:    "0000000",
		BuildTime: "2026-12-31T00:00:00Z",
	}
}

func (b BuildInfo) normalized() BuildInfo {
	def := DefaultBuildInfo()
	if strings.TrimSpace(b.Version) == "" {
		b.Version = def.Version
	}
	if strings.TrimSpace(b.Commit) == "" {
		b.Commit = def.Commit
	}
	if strings.TrimSpace(b.BuildTime) == "" {
		b.BuildTime = def.BuildTime
	}
	return b
}

// NodeDiscoveryHooks is the extension point through which M3 (PR-10) connects
// the verified SNP contract bundle to GET /.well-known/suzume-node:
//
//   - SignedBundle returns the signed_bundle object (for example a reference
//     to the Ed25519-signed SNP contract bundle with its verification
//     material). A nil return publishes "signed_bundle": null.
//   - Disabled returns the operation names disabled by the verified bundle's
//     kill switch (disabled[]). A nil return publishes "disabled": [].
//
// PR-05 leaves both hooks nil: the endpoint publishes the static discovery
// fields only.
type NodeDiscoveryHooks struct {
	SignedBundle func() any
	Disabled     func() []string
}

// Options configures Register. Zero values fall back to the default
// configuration, the real clock, DefaultBuildInfo, an all-recommended lifecycle
// registry (seeded from the manifests) and the standard Profile gate.
type Options struct {
	Config    *config.Config
	Clock     platform.Clock
	Build     BuildInfo
	Lifecycle *httpapi.LifecycleRegistry
	Gate      *httpapi.Gate
	Node      NodeDiscoveryHooks
}

// DefaultLifecycle builds the lifecycle registry seeded from the embedded
// Profile manifests (status, deprecated_at, sunset_at of each profile.json).
func DefaultLifecycle() *httpapi.LifecycleRegistry {
	defaults := make(map[httpapi.ProfileID]httpapi.LifecycleState, len(profileOrder))
	for _, id := range profileOrder {
		m := manifestCache[id]
		st := httpapi.LifecycleState{Status: m.Status}
		if m.DeprecatedAt != nil {
			t := *m.DeprecatedAt
			st.DeprecatedAt = &t
		}
		if m.SunsetAt != nil {
			t := *m.SunsetAt
			st.SunsetAt = &t
		}
		defaults[httpapi.ProfileID(id)] = st
	}
	return httpapi.NewLifecycleRegistry(defaults)
}

type discovery struct {
	cfg       *config.Config
	view      *config.FeatureView
	clock     platform.Clock
	build     BuildInfo
	lifecycle *httpapi.LifecycleRegistry
	gate      *httpapi.Gate
	node      NodeDiscoveryHooks
}

func newDiscovery(opts Options) *discovery {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	lifecycle := opts.Lifecycle
	if lifecycle == nil {
		lifecycle = DefaultLifecycle()
	}
	gate := opts.Gate
	if gate == nil {
		gate = httpapi.NewGate(cfg.FeatureView(), nil)
	}
	return &discovery{
		cfg:       cfg,
		view:      cfg.FeatureView(),
		clock:     clock,
		build:     opts.Build.normalized(),
		lifecycle: lifecycle,
		gate:      gate,
		node:      opts.Node,
	}
}

// Register adds every Discovery route to r:
//
//	GET /.well-known/suzume-mcp                       index only
//	GET /.well-known/suzume-node                      SNP discovery (static part)
//	GET /.well-known/oauth-protected-resource[/mcp|/api|/board]
//	GET /.well-known/oauth-authorization-server
//	GET /profiles/{id}/profile.json                   id in mcp|console|api|board
//	GET /profiles/{id}/errors.json
//	GET /errors/sv.json, GET /errors/np.json
//	GET /api/v0/meta
//
// No other well-known document exists: /.well-known/jwks.json and every
// unregistered path fall through to the router's 404 SV_REQ301.
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.New("discovery: nil router")
	}
	d := newDiscovery(opts)
	r.HandleFunc(http.MethodGet, PathWellKnown, d.handleWellKnown)
	r.HandleFunc(http.MethodGet, PathSuzumeNode, d.handleSuzumeNode)
	r.HandleFunc(http.MethodGet, PathOAuthProtectedResource, d.handleProtectedResource("", "SuzumeMCP"))
	r.HandleFunc(http.MethodGet, PathOAuthProtectedResource+"/mcp", d.handleProtectedResource("/mcp", "SuzumeMCP MCP Profile"))
	r.HandleFunc(http.MethodGet, PathOAuthProtectedResource+"/api", d.handleProtectedResource("/api/v0", "SuzumeMCP API Profile"))
	r.HandleFunc(http.MethodGet, PathOAuthProtectedResource+"/board", d.handleProtectedResource("/board/v0", "SuzumeMCP Board Profile"))
	r.HandleFunc(http.MethodGet, PathOAuthAuthorizationServer, d.handleAuthorizationServer)
	r.HandleFunc(http.MethodGet, PathProfileManifest, d.handleProfileManifest)
	r.HandleFunc(http.MethodGet, PathProfileErrors, d.handleProfileErrors)
	r.HandleFunc(http.MethodGet, PathErrorsSV, d.handleErrorCatalog("errors/sv.json"))
	r.HandleFunc(http.MethodGet, PathErrorsNP, d.handleErrorCatalog("errors/np.json"))
	r.HandleFunc(http.MethodGet, PathMeta, d.handleMeta)
	return nil
}

// baseURL returns the absolute public base URL used in the OAuth metadata
// documents (issuer, endpoints, resources). The configured public_url is
// authoritative; when it is empty (an unconfigured development instance) the
// request Host is used with the https scheme, and only if the Host contains
// characters outside the host grammar does it fall back to https://localhost.
func (d *discovery) baseURL(r *http.Request) string {
	if d.cfg.PublicURL != "" {
		return d.cfg.PublicURL
	}
	if r != nil && validHostHeader(r.Host) {
		return "https://" + r.Host
	}
	return "https://localhost"
}

// validHostHeader accepts host[:port] (DNS name, IPv4 or bracketed IPv6).
func validHostHeader(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}
