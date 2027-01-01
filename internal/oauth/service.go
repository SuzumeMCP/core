package oauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Audience values (tokens.audience CHECK constraint).
const (
	AudienceMCP     = "mcp"
	AudienceAPI     = "api"
	AudienceBoard   = "board"
	AudienceConsole = "console"
)

// Service-side TTL defaults that have no configuration key in PR-06.
const (
	// DefaultAbsoluteTokenTTLSec is the absolute lifetime of a token family
	// (no sliding extension): 30 days.
	DefaultAbsoluteTokenTTLSec int64 = 30 * 24 * 60 * 60
	// DefaultDPoPNonceTTLSec is how long a server-issued DPoP nonce is valid.
	DefaultDPoPNonceTTLSec int64 = 300
	// DPoPClockSkewSec is the accepted |now - iat| window for DPoP proofs.
	DPoPClockSkewSec int64 = 60
	// DefaultCIMDMaxBytes caps a CIMD metadata document (64 KiB).
	DefaultCIMDMaxBytes int64 = 64 * 1024
	// DefaultCIMDCacheTTLSec is the CIMD cache lifetime (1 hour).
	DefaultCIMDCacheTTLSec int64 = 3600
	// DefaultCIMDTimout is the timeout of one CIMD fetch.
	DefaultCIMDTimeout = 5 * time.Second
	// DefaultMaxDCRClients caps the number of DCR-registered clients.
	DefaultMaxDCRClients = 500
	// WaitCookieName is the waiting-session cookie of GET /authorize.
	WaitCookieName = "suzume_oauth_wait"
	// WaitCookiePath scopes the waiting cookie to /authorize.
	WaitCookiePath = "/authorize"
)

// Secrets are the server-held HMAC keys used by the OAuth domain. They come
// from server_secrets (oauth_code_hmac, dpop_nonce_hmac) and never leave the
// process.
type Secrets struct {
	// CodeHMAC is the oauth_code_hmac key: HMAC-SHA-256(oauth_code_hmac, code).
	CodeHMAC []byte
	// DPoPNonceHMAC is the dpop_nonce_hmac key used to hash DPoP nonces.
	// When empty, nonces are hashed with plain SHA-256.
	DPoPNonceHMAC []byte
}

// Options configures NewService.
type Options struct {
	Store   *store.Store
	Config  *config.Config
	Clock   platform.Clock
	Secrets Secrets
	// IDs overrides the identifier generator (tests); nil uses a generator on
	// the service clock.
	IDs *platform.Generator
	// Logger receives redacted operational logs. The service never logs codes,
	// tokens, secrets or proofs.
	Logger *slog.Logger
	// CIMDTransport overrides the HTTP transport used to fetch CIMD documents.
	// nil uses the SSRF-hardened HTTPS transport (connection-time IP check).
	CIMDTransport http.RoundTripper
	// InitialAccessToken is the bearer token required by /register when
	// oauth.dcr_mode = "initial_access_token". It is compared by SHA-256 in
	// constant time; an empty value rejects every registration in that mode.
	InitialAccessToken string
	// AbsoluteTokenTTLSec overrides DefaultAbsoluteTokenTTLSec.
	AbsoluteTokenTTLSec int64
	// CIMDMaxBytes overrides DefaultCIMDMaxBytes.
	CIMDMaxBytes int64
	// CIMDCacheTTLSec overrides DefaultCIMDCacheTTLSec.
	CIMDCacheTTLSec int64
	// CIMDTimeout overrides DefaultCIMDTimeout.
	CIMDTimeout time.Duration
}

// Service is the OAuth domain service shared by entry/oauth, entry/console
// (PR-08) and the protected-resource entry points (PR-14+).
type Service struct {
	st    *store.Store
	cfg   *config.Config
	clock platform.Clock
	ids   *platform.Generator

	codeHMACKey  []byte
	dpopNonceKey []byte
	logger       *slog.Logger

	cimd         cimdFetcher
	iatHash      [32]byte
	hasIAT       bool
	absTTLSec    int64
	cimdMaxBytes int64

	// config-derived values (copied so the service is immutable after New)
	dcrMode             string
	dcrPendingTTLSec    int64
	cimdEnabled         bool
	accessTTLSec        int64
	consoleAccessTTLSec int64
	authCodeTTLSec      int64
	codeTTLSec          int64
	publicURL           string
	staticBearerEnabled bool
}

// NewService validates opts and builds the OAuth domain service.
func NewService(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.NewInvalidConfig("oauth: store is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	if len(opts.Secrets.CodeHMAC) < 16 {
		return nil, errors.NewInvalidConfig("oauth: oauth_code_hmac secret is required")
	}
	ids := opts.IDs
	if ids == nil {
		ids = platform.NewGenerator(clock)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Service{
		st:                  opts.Store,
		cfg:                 cfg,
		clock:               clock,
		ids:                 ids,
		codeHMACKey:         append([]byte(nil), opts.Secrets.CodeHMAC...),
		dpopNonceKey:        append([]byte(nil), opts.Secrets.DPoPNonceHMAC...),
		logger:              logger,
		dcrMode:             cfg.OAuth.DCRMode,
		dcrPendingTTLSec:    cfg.OAuth.DCRPendingTTLSec,
		cimdEnabled:         cfg.OAuth.CIMDEnabled,
		accessTTLSec:        cfg.OAuth.AccessTokenTTLSec,
		consoleAccessTTLSec: cfg.Console.AccessTokenTTLSec,
		authCodeTTLSec:      cfg.OAuth.AuthCodeTTLSec,
		codeTTLSec:          cfg.OAuth.CodeTTLSec,
		publicURL:           strings.TrimRight(cfg.PublicURL, "/"),
		staticBearerEnabled: cfg.MCP.StaticBearerEnabled,
		absTTLSec:           DefaultAbsoluteTokenTTLSec,
		cimdMaxBytes:        DefaultCIMDMaxBytes,
	}
	if opts.AbsoluteTokenTTLSec > 0 {
		s.absTTLSec = opts.AbsoluteTokenTTLSec
	}
	if opts.CIMDMaxBytes > 0 {
		s.cimdMaxBytes = opts.CIMDMaxBytes
	}
	cacheTTL := DefaultCIMDCacheTTLSec
	if opts.CIMDCacheTTLSec > 0 {
		cacheTTL = opts.CIMDCacheTTLSec
	}
	timeout := DefaultCIMDTimeout
	if opts.CIMDTimeout > 0 {
		timeout = opts.CIMDTimeout
	}
	if strings.TrimSpace(opts.InitialAccessToken) != "" {
		s.iatHash = sha256.Sum256([]byte(opts.InitialAccessToken))
		s.hasIAT = true
	}
	s.cimd = newCIMDFetcher(opts.CIMDTransport, s.cimdMaxBytes, timeout, cacheTTL)
	return s, nil
}

// Clock returns the service clock (used by tests).
func (s *Service) Clock() platform.Clock { return s.clock }

// DCRMode returns the configured oauth.dcr_mode policy value.
func (s *Service) DCRMode() string { return s.dcrMode }

// --- small crypto / encoding helpers -------------------------------------

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sha256BytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sha256Base64URL(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Service) codeHMAC(code string) string {
	m := hmac.New(sha256.New, s.codeHMACKey)
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Service) hashNonce(nonce string) string {
	if len(s.dpopNonceKey) > 0 {
		m := hmac.New(sha256.New, s.dpopNonceKey)
		m.Write([]byte(nonce))
		return "hmac:" + hex.EncodeToString(m.Sum(nil))
	}
	return "sha256:" + sha256Hex(nonce)
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Service) nowUnix() int64 { return s.clock.Now().Unix() }

// --- audience / scope helpers --------------------------------------------

// consoleScopePrefixes are the prefixes treated as "console-family" scope
// tokens (never granted to DCR / CIMD clients).
func isConsoleScopeToken(tok string) bool {
	t := strings.ToLower(tok)
	if t == "console" {
		return true
	}
	for _, p := range []string{"console.", "console:", "console/", "console_", "console-"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// hasConsoleScope reports whether scope contains any console-family token.
func hasConsoleScope(scope string) bool {
	for _, tok := range strings.Fields(scope) {
		if isConsoleScopeToken(tok) {
			return true
		}
	}
	return false
}

// validScopeString checks the RFC 6749 scope grammar: visible ASCII scope
// tokens separated by single spaces.
func validScopeString(scope string) bool {
	if scope == "" {
		return true
	}
	if strings.HasPrefix(scope, " ") || strings.HasSuffix(scope, " ") || strings.Contains(scope, "  ") {
		return false
	}
	for _, tok := range strings.Split(scope, " ") {
		if tok == "" || len(tok) > 128 {
			return false
		}
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				return false
			}
		}
	}
	return true
}

func isAudience(a string) bool {
	switch a {
	case AudienceMCP, AudienceAPI, AudienceBoard, AudienceConsole:
		return true
	}
	return false
}

// scopeSubset reports whether every token of requested appears in allowed.
func scopeSubset(requested, allowed string) bool {
	if requested == "" {
		return true
	}
	set := map[string]struct{}{}
	for _, t := range strings.Fields(allowed) {
		set[t] = struct{}{}
	}
	for _, t := range strings.Fields(requested) {
		if _, ok := set[t]; !ok {
			return false
		}
	}
	return true
}

// resourcePathToAudience maps a profile path suffix to its audience.
func resourcePathToAudience(p string) (string, bool) {
	switch strings.TrimRight(p, "/") {
	case "", "/mcp":
		return AudienceMCP, true
	case "/api", "/api/v0":
		return AudienceAPI, true
	case "/board", "/board/v0":
		return AudienceBoard, true
	case "/console", "/console/v0":
		return AudienceConsole, true
	}
	return "", false
}

// NormalizeResource implements RFC 8707 resource normalization to an
// audience: the short names mcp/api/board/console are accepted, as are the
// absolute resource identifiers the server publishes in its RFC 9728 metadata
// (https://<public_url>/mcp, /api/v0, /board/v0, /console/v0). An empty
// resource defaults to mcp. Unknown or foreign resources are rejected with
// SV_REQ102 INVALID_PARAMETER.
func (s *Service) NormalizeResource(raw string) (string, *errors.Error) {
	r := strings.TrimSpace(raw)
	if r == "" {
		return AudienceMCP, nil
	}
	lower := strings.ToLower(r)
	switch lower {
	case AudienceMCP, AudienceAPI, AudienceBoard, AudienceConsole:
		return lower, nil
	}
	u, err := url.Parse(r)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return "", oauthErr("SV_REQ102", "resource must be an audience name or an absolute https URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", oauthErr("SV_REQ102", "resource URL scheme is not accepted")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", oauthErr("SV_REQ102", "resource URL must not carry userinfo, query or fragment")
	}
	if s.publicURL != "" {
		if !strings.EqualFold(u.Scheme+"://"+u.Host, s.publicURL) {
			return "", oauthErr("SV_REQ102", "resource does not belong to this server")
		}
	}
	aud, ok := resourcePathToAudience(u.Path)
	if !ok {
		return "", oauthErr("SV_REQ102", "resource path is not a known profile resource")
	}
	return aud, nil
}

// --- client input validation helpers --------------------------------------

// validateRedirectURI accepts the redirect URIs of OAuth clients: an absolute
// URI with no fragment and no userinfo. https is always accepted; http only
// for loopback hosts; other schemes are rejected except for native app custom
// schemes that are not dangerous web schemes.
func validateRedirectURI(raw string) bool {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Fragment != "" || u.User != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return u.Hostname() != ""
	case "http":
		return isLoopbackHost(u.Hostname())
	case "javascript", "data", "vbscript", "file", "blob", "about":
		return false
	default:
		// Native application custom scheme (e.g. vscode://callback).
		return u.Host != "" || u.Path != ""
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

// redirectHostOf returns scheme://host[:port] (lowercased host) for a
// validated redirect URI.
func redirectHostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// buildRedirectResponse appends query parameters to a redirect URI, keeping
// any existing query parameters. state is only included when non-empty.
func buildRedirectResponse(redirectURI string, params map[string]string, order []string) (string, bool) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", false
	}
	q := u.Query()
	for _, k := range order {
		v, ok := params[k]
		if !ok || (k == "state" && v == "") {
			continue
		}
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}
