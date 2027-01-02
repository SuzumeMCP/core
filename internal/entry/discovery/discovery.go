package discovery

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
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

// NodeDiscoverySnapshot is the dynamic part of the SNP v0.2.0 §3 discovery
// response supplied through NodeDiscoveryHooks.Snapshot: the verified signed
// bundle's security-relevant fields (transports, sig_algs, e2ee_suites,
// experimental_features, disabled[], security_advisories[] and the
// signed_bundle pointer), the pairing mode and the Server limits. Zero values
// fall back to the protocol.json v0.2.0 defaults.
type NodeDiscoverySnapshot struct {
	// ProtocolVersions is the offered wire version list (e.g. ["0.2"]).
	ProtocolVersions []string
	// Pairing is "approval" or "closed" (anything else publishes "approval").
	Pairing string
	// Transports, SigAlgs and E2EESuites mirror the verified signed bundle.
	Transports []string
	SigAlgs    []string
	E2EESuites []string
	// ExperimentalFeatures is the feature flag map (nil publishes {}).
	ExperimentalFeatures map[string]bool
	// Disabled mirrors the verified bundle's disabled[] entries with their
	// {kind, target, reason?, advisory_id?, since?} objects (nil publishes []).
	Disabled []snp.DisabledEntry
	// SecurityAdvisories mirrors the verified bundle's security_advisories[]
	// objects (nil publishes []).
	SecurityAdvisories []json.RawMessage
	// SignedBundle is the pointer to the official signed release bundle; nil
	// omits the signed_bundle member so the Node fails closed.
	SignedBundle *snp.SignedBundle
	// Limits advertises the Server limits; zero values publish the
	// protocol.json defaults.
	Limits NodeDiscoveryLimits
}

// NodeDiscoveryHooks is the extension point through which the Node domain
// connects the verified SNP contract bundle, pairing mode and limits to
// GET /.well-known/suzume-node (SNP v0.2.0 §3). A nil Snapshot publishes the
// protocol.json v0.2.0 defaults (no signed_bundle pointer).
type NodeDiscoveryHooks struct {
	Snapshot func() NodeDiscoverySnapshot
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
