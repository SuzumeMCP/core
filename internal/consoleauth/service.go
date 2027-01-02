// Package consoleauth is the L2 fully passwordless Console authentication
// domain: WebAuthn, TOTP, P-256 device keys (DPoP / RFC 9421), __Host-
// session cookies with CSRF/Origin checks, single-use reauth, and last-
// credential protection.
//
// There is no password authentication or password management API: Console
// administrators authenticate with a WebAuthn passkey (preferred), a TOTP
// code (fallback) or a P-256 device key (DPoP ES256 / RFC 9421
// ecdsa-p256-sha256). Ed25519 device keys, DER signatures and the SNP
// "suzume-node" tag are rejected.
//
// Dependencies: store, crypto, ratelimit (L0-L1). Optional: the WebAuthn
// ceremony verification uses github.com/go-webauthn/webauthn (BSD-3-Clause).
package consoleauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/crypto"
	svcerrors "github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Protocol names fixed by the Console authentication design (plan §2.3.3).
const (
	// SessionCookieName is the browser session cookie (__Host- prefix: no
	// Domain attribute, Path=/, Secure, HttpOnly, SameSite=Strict).
	SessionCookieName = "__Host-suzume_session"
	// CSRFHeaderName carries the per-session CSRF token on unsafe methods.
	CSRFHeaderName = "X-Suzume-CSRF"
	// ReauthHeaderName carries the short-lived reauth token.
	ReauthHeaderName = "X-Suzume-Reauth"
	// DPoPHeaderName carries the DPoP proof JWT.
	DPoPHeaderName = "DPoP"
	// DPoPNonceHeaderName carries the server-issued DPoP nonce.
	DPoPNonceHeaderName = "DPoP-Nonce"
	// RFC9421TagConsole is the RFC 9421 signature tag for the Console profile.
	RFC9421TagConsole = "suzume-console"
	// RFC9421TagNode is the SNP signature tag that must never be accepted here.
	RFC9421TagNode = "suzume-node"
)

// Session auth_method values (console_sessions.auth_method CHECK).
const (
	AuthMethodCookieWebAuthn   = "cookie_webauthn"
	AuthMethodCookieTOTP       = "cookie_totp"
	AuthMethodDeviceKeyDPoP    = "device_key_dpop"
	AuthMethodDeviceKeyRFC9421 = "device_key_rfc9421"
)

// AuditAuthMethodSessionCookie is the audit_logs detail auth_method value for
// every Cookie session (both cookie_webauthn and cookie_totp). The per-request
// device-key methods are recorded as device_key_rfc9421 / device_key_dpop.
const AuditAuthMethodSessionCookie = "session_cookie"

// Challenge purposes (console_challenges.purpose CHECK).
const (
	PurposeWebAuthnLogin    = "webauthn_login"
	PurposeWebAuthnRegister = "webauthn_register"
	PurposeTOTPEnroll       = "totp_enroll"
)

// Device key algorithms (device_keys.alg CHECK).
const (
	AlgDeviceRFC9421 = "ecdsa-p256-sha256"
	AlgDeviceDPoP    = "ES256"
)

// Reauth action scopes (plan §2.3.3). Single-use scopes consume the token and
// bind it to one target_id; reusable scopes may be used repeatedly inside the
// 300 second TTL.
const (
	ScopeOAuthDecide           = "oauth.decide"
	ScopeKeysManage            = "keys.manage"
	ScopeStopsRelease          = "stops.release"
	ScopeAdminCredentialManage = "admin.credential.manage"
	ScopeGrantsWrite           = "grants.write"
	ScopeGuardrailsWrite       = "guardrails.write"
	ScopeSettingsWrite         = "settings.write"
	ScopeFeaturesWrite         = "features.write"
	ScopeMCPAliasesWrite       = "mcp_aliases.write"
	ScopeManifestApprove       = "manifest.approve"
	ScopeFilesForceDelete      = "files.force_delete"
	ScopeNodesRevoke           = "nodes.revoke"
	ScopePrincipalsWake        = "principals.wake"
	ScopeScreenshotsDelete     = "screenshots.delete"
	ReauthModeSingleUse        = "single_use"
	ReauthModeScopeReusable    = "scope_reusable"
)

var singleUseScopes = map[string]struct{}{
	ScopeOAuthDecide:           {},
	ScopeKeysManage:            {},
	ScopeStopsRelease:          {},
	ScopeAdminCredentialManage: {},
}

var reusableScopes = map[string]struct{}{
	ScopeGrantsWrite:       {},
	ScopeGuardrailsWrite:   {},
	ScopeSettingsWrite:     {},
	ScopeFeaturesWrite:     {},
	ScopeMCPAliasesWrite:   {},
	ScopeManifestApprove:   {},
	ScopeFilesForceDelete:  {},
	ScopeNodesRevoke:       {},
	ScopePrincipalsWake:    {},
	ScopeScreenshotsDelete: {},
}

// ReauthScopeMode returns (mode, ok) for an action scope.
func ReauthScopeMode(scope string) (string, bool) {
	if _, ok := singleUseScopes[scope]; ok {
		return ReauthModeSingleUse, true
	}
	if _, ok := reusableScopes[scope]; ok {
		return ReauthModeScopeReusable, true
	}
	return "", false
}

// Defaults not exposed as configuration keys.
const (
	defaultChallengeTTLSec int64 = 300
	defaultDPoPNonceTTLSec int64 = 300
	dpopClockSkewSec       int64 = 60
	httpSigClockSkewSec    int64 = 60
	maxRequestBodyBytes    int64 = 64 * 1024
)

// Options configures NewService.
type Options struct {
	// Store is the SQLite store (required).
	Store *store.Store
	// Config is the server configuration (nil means config.Default()).
	Config *config.Config
	// Clock drives every timestamp (nil means platform.RealClock).
	Clock platform.Clock
	// KEK encrypts TOTP secrets at rest in totp_credentials.secret_enc.
	KEK *crypto.KEK
	// IPHashSalt is the server-held ip_hash_salt secret used to pseudonymise
	// the client IP and the User-Agent (required, non-empty).
	IPHashSalt []byte
	// IDs overrides the identifier generator (nil uses a generator on Clock).
	IDs *platform.Generator
	// Logger receives redacted operational logs; secrets are never logged.
	Logger *slog.Logger
	// ChallengeTTLSec overrides the 300 second challenge lifetime.
	ChallengeTTLSec int64
}

// Fault is the typed error returned by consoleauth. It carries the public
// catalog error and optionally the Retry-After seconds of a lockout
// (429 CO_AUT501).
type Fault struct {
	Err        *svcerrors.Error
	RetryAfter int
}

// Error implements the error interface.
func (f *Fault) Error() string {
	if f == nil || f.Err == nil {
		return "<nil>"
	}
	return f.Err.Error()
}

// Unwrap lets errors.As reach the catalog error.
func (f *Fault) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.Err
}

func fault(code, detail string) *Fault {
	return &Fault{Err: svcerrors.New(code).WithDetail(detail)}
}

func internalFault(detail string) *Fault {
	return fault("SV_SYS902", detail)
}

// FaultFromCode builds a typed Fault from a public catalog code and detail.
func FaultFromCode(code, detail string) *Fault { return fault(code, detail) }

// Service is the Console authentication domain service.
type Service struct {
	st      *store.Store
	cfg     *config.Config
	clock   platform.Clock
	ids     *platform.Generator
	kek     *crypto.KEK
	salt    []byte
	log     *slog.Logger
	auditor *audit.Recorder

	idleTTLSec      int64
	maxTTLSec       int64
	reauthTTLSec    int64
	challengeTTLSec int64
	allowedOrigins  map[string]struct{}
	trust           *platform.ProxyTrust
}

// NewService validates opts and returns the Console authentication service.
func NewService(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, fault("SV_SYS902", "consoleauth: store is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	if len(opts.IPHashSalt) == 0 {
		return nil, fault("SV_SYS902", "consoleauth: IP hash salt is required")
	}
	if opts.KEK == nil {
		return nil, fault("SV_SYS902", "consoleauth: KEK is required for TOTP secrets")
	}
	ids := opts.IDs
	if ids == nil {
		ids = platform.NewGenerator(clock)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	challengeTTL := opts.ChallengeTTLSec
	if challengeTTL <= 0 {
		challengeTTL = defaultChallengeTTLSec
	}
	allowed := make(map[string]struct{}, len(cfg.Console.AllowedOrigins))
	for _, raw := range cfg.Console.AllowedOrigins {
		if norm, ok := normalizeOrigin(raw); ok {
			allowed[norm] = struct{}{}
		}
	}
	return &Service{
		st:              opts.Store,
		cfg:             cfg,
		clock:           clock,
		ids:             ids,
		kek:             opts.KEK,
		salt:            append([]byte(nil), opts.IPHashSalt...),
		log:             logger,
		auditor:         audit.NewRecorder(clock),
		idleTTLSec:      cfg.Console.SessionIdleTTLSec,
		maxTTLSec:       cfg.Console.SessionMaxTTLSec,
		reauthTTLSec:    cfg.Console.ReauthTTLSec,
		challengeTTLSec: challengeTTL,
		allowedOrigins:  allowed,
		trust:           cfg.ProxyTrust(),
	}, nil
}

// Clock returns the time source (used by tests).
func (s *Service) Clock() platform.Clock { return s.clock }

// AuditAppender returns the append-only audit writer (the store) so the Console
// API can record its decisions through internal/audit without the entry
// package ever touching internal/store.
func (s *Service) AuditAppender() audit.Appender { return s.st }

// BucketIP returns the pseudonymised client IP (keyed hash using the server
// ip_hash_salt) used as the IP dimension of (admin_principal_id, IP) lockout
// buckets and audit records. The raw IP is never stored.
func (s *Service) BucketIP(r *http.Request) string { return s.ipHash(r) }

// RejectBearerCredential returns 403 CO_AUT201 when the request carries an
// Authorization: Bearer credential that resolves to a token row. AI principal
// tokens and OAuth client tokens (DCR/CIMD included) may never access the
// Console API. Unknown Bearer values and requests without one return nil so
// normal session authentication answers 401 CO_AUT205.
func (s *Service) RejectBearerCredential(ctx context.Context, r *http.Request) *Fault {
	if r == nil {
		return nil
	}
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) < 8 || !strings.EqualFold(h[:7], "Bearer ") {
		return nil
	}
	raw := strings.TrimSpace(h[7:])
	if raw == "" {
		return nil
	}
	if _, err := s.st.GetTokenByHash(ctx, sha256Hex(raw)); err != nil {
		return nil
	}
	return fault("CO_AUT201", "Bearer tokens cannot access the Console API")
}

func (s *Service) nowUnix() int64 { return s.clock.Now().Unix() }

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// clientIP returns the client address string for hashing and log-free
// bucketing. Forwarding headers are honoured only from trusted proxies.
func (s *Service) clientIP(r *http.Request) string {
	addr := s.trust.ClientIP(r)
	if !addr.IsValid() {
		return "unknown"
	}
	return addr.String()
}

func (s *Service) ipHash(r *http.Request) string {
	h, err := platform.HashIP(s.salt, s.clientIP(r))
	if err != nil {
		return "unknown"
	}
	return h
}

func (s *Service) uaHash(r *http.Request) string {
	h, err := platform.HashUserAgent(s.salt, r.UserAgent())
	if err != nil {
		return "unknown"
	}
	return h
}

// loginMethods returns the login methods ordered with the configured
// preference first (WebAuthn preferred, TOTP fallback; console.mfa selects the
// preferred one).
func (s *Service) loginMethods() (methods []string, preferred string) {
	if s.cfg.Console.MFA == config.MFATOTP {
		return []string{"totp", "webauthn", "device_key_dpop", "device_key_rfc9421"}, "totp"
	}
	return []string{"webauthn", "totp", "device_key_dpop", "device_key_rfc9421"}, "webauthn"
}

// sameOrigin returns the normalised same-origin of the request: the origin of
// public_url when configured, otherwise https://<Host>.
func (s *Service) sameOrigin(r *http.Request) string {
	if s.cfg.PublicURL != "" {
		if norm, ok := normalizeOrigin(s.cfg.PublicURL); ok {
			return norm
		}
	}
	if r != nil && validHost(r.Host) {
		if norm, ok := normalizeOrigin("https://" + r.Host); ok {
			return norm
		}
	}
	return "https://localhost"
}

// absoluteBase returns the configured public base URL (scheme://host[:port])
// or https://<Host> for an instance without public_url.
func (s *Service) absoluteBase(r *http.Request) string {
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	if r != nil && validHost(r.Host) {
		return "https://" + r.Host
	}
	return "https://localhost"
}

// normalizeOrigin validates scheme://host[:port] and lower-cases it, dropping
// default ports.
func normalizeOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostOut := host
	if strings.Contains(host, ":") {
		hostOut = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + hostOut + ":" + port, true
	}
	return scheme + "://" + hostOut, true
}

// validHost accepts host[:port] (DNS name, IPv4 or bracketed IPv6).
func validHost(host string) bool {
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

// IsUnsafeMethod reports whether method changes state and therefore requires
// the CSRF token, Origin and Sec-Fetch-Site verification.
func IsUnsafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	}
	return true
}

// PrincipalView is the administrator summary returned by login and /auth/me.
type PrincipalView struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	DisplayName    string `json:"display_name,omitempty"`
	Kind           string `json:"kind"`
	IsConsoleAdmin bool   `json:"is_console_admin"`
}

// SessionView is the session summary returned by login and /auth/me.
type SessionView struct {
	ID            string `json:"id"`
	AuthMethod    string `json:"auth_method"`
	CreatedAt     int64  `json:"created_at"`
	LastSeenAt    int64  `json:"last_seen_at"`
	IdleExpiresAt int64  `json:"idle_expires_at"`
	MaxExpiresAt  int64  `json:"max_expires_at"`
}

// LoginResult is returned by every successful Console login.
type LoginResult struct {
	Principal PrincipalView `json:"principal"`
	Session   SessionView   `json:"session"`
	// CSRFToken is the per-session CSRF token; it is also hashed in the
	// session row. Send it back in X-Suzume-CSRF on unsafe methods.
	CSRFToken string   `json:"csrf_token"`
	Methods   []string `json:"methods"`
	Preferred string   `json:"preferred"`
	// SessionToken is the raw __Host-suzume_session cookie value. It is only
	// handed to SetSessionCookie and is never serialized.
	SessionToken string `json:"-"`
}

// SessionInfo is the authenticated session attached to a request.
//
// For a Cookie session ID is the console_sessions.id. For per-request
// device-key authentication (RFC 9421 / DPoP) no session is fabricated: ID is
// empty, AuthMethod is device_key_rfc9421 / device_key_dpop and KeyID holds
// the authenticating device key's key_id (device_keys.key_id).
type SessionInfo struct {
	ID            string
	PrincipalID   string
	AuthMethod    string
	KeyID         string
	CSRFTokenHash string
	UAHash        string
	IPHash        string
	CreatedAt     int64
	LastSeenAt    int64
	IdleExpiresAt int64
	MaxExpiresAt  int64
}

// IsDeviceKey reports whether the request was authenticated per request with a
// device key (RFC 9421 or DPoP) instead of a Cookie session.
func (sess *SessionInfo) IsDeviceKey() bool {
	if sess == nil {
		return false
	}
	return sess.AuthMethod == AuthMethodDeviceKeyRFC9421 || sess.AuthMethod == AuthMethodDeviceKeyDPoP
}

// AuditAuthMethod returns the audit_logs detail auth_method value of the
// session: session_cookie for a Cookie session, device_key_rfc9421 or
// device_key_dpop for per-request device-key authentication.
func (sess *SessionInfo) AuditAuthMethod() string {
	if sess == nil {
		return ""
	}
	if sess.IsDeviceKey() {
		return sess.AuthMethod
	}
	if sess.ID != "" || sess.AuthMethod == AuthMethodCookieWebAuthn || sess.AuthMethod == AuthMethodCookieTOTP {
		return AuditAuthMethodSessionCookie
	}
	return sess.AuthMethod
}

// WithAuditIdentity returns a copy of detail carrying the Console
// authentication identity required in audit_logs.detail_json: auth_method is
// always set and, for per-request device-key authentication, key_id is the
// authenticating device key's key_id (device_keys.key_id). When detail
// already carries a different "key_id" (a device key being registered), that
// target value is preserved under "target_key_id". The input map is never
// mutated, so callers can share a detail literal across requests.
func WithAuditIdentity(detail map[string]any, authMethod, keyID string) map[string]any {
	out := make(map[string]any, len(detail)+2)
	for k, v := range detail {
		out[k] = v
	}
	if authMethod != "" {
		out["auth_method"] = authMethod
	}
	if keyID != "" {
		if prev, ok := out["key_id"]; ok && prev != keyID {
			if _, hasTarget := out["target_key_id"]; !hasTarget {
				out["target_key_id"] = prev
			}
		}
		out["key_id"] = keyID
	}
	return out
}

// createSession inserts a new console session and builds the LoginResult.
func (s *Service) createSession(ctx context.Context, p store.Principal, authMethod string, r *http.Request) (*LoginResult, *Fault) {
	token, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalFault("session token generation failed")
	}
	csrf, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalFault("CSRF token generation failed")
	}
	id, err := s.ids.New(platform.PrefixConsoleSession)
	if err != nil {
		return nil, internalFault("session id generation failed")
	}
	now := s.nowUnix()
	idle := now + s.idleTTLSec
	maxExp := now + s.maxTTLSec
	if idle > maxExp {
		idle = maxExp
	}
	row := store.ConsoleSession{
		ID:               id,
		SessionHash:      sha256Hex(token),
		AdminPrincipalID: p.ID,
		AuthMethod:       authMethod,
		CSRFTokenHash:    sha256Hex(csrf),
		UAHash:           s.uaHash(r),
		InitialIPHash:    s.ipHash(r),
		CreatedAt:        now,
		LastSeenAt:       now,
		IdleExpiresAt:    idle,
		MaxExpiresAt:     maxExp,
	}
	if cerr := s.st.CreateConsoleSession(ctx, row); cerr != nil {
		s.log.Error("console session insert failed", "error", "store")
		return nil, internalFault("session persistence failed")
	}
	methods, preferred := s.loginMethods()
	return &LoginResult{
		Principal: PrincipalView{
			ID: p.ID, Name: p.Name, DisplayName: p.DisplayName, Kind: p.Kind,
			IsConsoleAdmin: p.IsConsoleAdmin,
		},
		Session: SessionView{
			ID: id, AuthMethod: authMethod, CreatedAt: now, LastSeenAt: now,
			IdleExpiresAt: idle, MaxExpiresAt: maxExp,
		},
		CSRFToken:    csrf,
		Methods:      methods,
		Preferred:    preferred,
		SessionToken: token,
	}, nil
}

// SetSessionCookie writes the __Host-suzume_session cookie
// (HttpOnly; Secure; SameSite=Strict; Path=/, no Domain).
func SetSessionCookie(w http.ResponseWriter, token string, maxAgeSec int64) {
	if maxAgeSec < 0 {
		maxAgeSec = 0
	}
	if maxAgeSec > 604800 {
		maxAgeSec = 604800
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(maxAgeSec),
	})
}

// ClearSessionCookie expires the session cookie.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// Authenticate validates the __Host-suzume_session cookie of r: the session
// must exist, be unrevoked, inside its idle and maximum lifetimes, and bound to
// the same User-Agent hash and initial IP hash. A User-Agent or IP change
// revokes the session and requires re-authentication (401 CO_AUT205).
func (s *Service) Authenticate(ctx context.Context, r *http.Request) (*SessionInfo, *Fault) {
	if r == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie == nil || cookie.Value == "" {
		return nil, fault("CO_AUT205", "console session required")
	}
	row, gerr := s.st.GetConsoleSessionByHash(ctx, sha256Hex(cookie.Value))
	if gerr != nil {
		if store.IsKind(gerr, store.KindNotFound) {
			return nil, fault("CO_AUT205", "console session is invalid or expired")
		}
		return nil, internalFault("session lookup failed")
	}
	now := s.nowUnix()
	expired := row.RevokedAt != nil || now >= row.MaxExpiresAt || now >= row.IdleExpiresAt
	if expired {
		return nil, fault("CO_AUT205", "console session is expired or revoked")
	}
	if !constantTimeEqual(s.uaHash(r), row.UAHash) || !constantTimeEqual(s.ipHash(r), row.InitialIPHash) {
		_ = s.st.RevokeConsoleSession(ctx, row.ID, "binding_changed", now)
		return nil, fault("CO_AUT205", "session binding changed; re-authentication required")
	}
	p, perr := s.st.GetPrincipal(ctx, row.AdminPrincipalID)
	if perr != nil || p.Status != "active" || !p.IsConsoleAdmin {
		_ = s.st.RevokeConsoleSession(ctx, row.ID, "principal_unavailable", now)
		return nil, fault("CO_AUT205", "console principal is not active")
	}
	newIdle := now + s.idleTTLSec
	if newIdle > row.MaxExpiresAt {
		newIdle = row.MaxExpiresAt
	}
	if terr := s.st.TouchConsoleSession(ctx, row.ID, now, newIdle); terr != nil {
		return nil, internalFault("session touch failed")
	}
	return &SessionInfo{
		ID: row.ID, PrincipalID: row.AdminPrincipalID, AuthMethod: row.AuthMethod,
		CSRFTokenHash: row.CSRFTokenHash, UAHash: row.UAHash, IPHash: row.InitialIPHash,
		CreatedAt: row.CreatedAt, LastSeenAt: now, IdleExpiresAt: newIdle, MaxExpiresAt: row.MaxExpiresAt,
	}, nil
}

// ValidateUnsafeRequest verifies the CSRF token, Origin and Sec-Fetch-Site of
// a state-changing request made with a Cookie session. Any missing or
// mismatching value is 403 CO_AUT203. console.allowed_origins is consulted
// only when the Origin differs from the same-origin; Sec-Fetch-Site:
// cross-site is always refused.
func (s *Service) ValidateUnsafeRequest(sess *SessionInfo, r *http.Request) *Fault {
	if sess == nil || r == nil {
		return fault("CO_AUT203", "CSRF or Origin verification failed")
	}
	csrf := r.Header.Get(CSRFHeaderName)
	if csrf == "" || sess.CSRFTokenHash == "" || !constantTimeEqual(sha256Hex(csrf), sess.CSRFTokenHash) {
		return fault("CO_AUT203", "CSRF token is missing or invalid")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return fault("CO_AUT203", "Origin header is required")
	}
	normOrigin, ok := normalizeOrigin(origin)
	if !ok {
		return fault("CO_AUT203", "Origin header is invalid")
	}
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs == "" {
		return fault("CO_AUT203", "Sec-Fetch-Site header is required")
	}
	if sfs == "cross-site" {
		return fault("CO_AUT203", "cross-site requests are refused")
	}
	if sfs != "same-origin" && sfs != "same-site" && sfs != "none" {
		return fault("CO_AUT203", "Sec-Fetch-Site is not acceptable")
	}
	if normOrigin == s.sameOrigin(r) {
		return nil
	}
	if _, allowed := s.allowedOrigins[normOrigin]; allowed {
		return nil
	}
	return fault("CO_AUT203", "Origin does not match the Console origin")
}

// Logout revokes the session and is idempotent. A per-request device-key
// authentication has no session row (ID is empty): there is nothing to revoke,
// so logout is a successful no-op for it.
func (s *Service) Logout(ctx context.Context, sess *SessionInfo) *Fault {
	if sess == nil {
		return fault("CO_AUT205", "console session required")
	}
	if sess.ID == "" {
		return nil
	}
	if err := s.st.RevokeConsoleSession(ctx, sess.ID, "logout", s.nowUnix()); err != nil {
		return internalFault("session revocation failed")
	}
	return nil
}

// MeResult is the GET /console/v0/auth/me response.
type MeResult struct {
	Principal   PrincipalView   `json:"principal"`
	Session     SessionView     `json:"session"`
	Credentials *CredentialList `json:"credentials"`
	Methods     []string        `json:"methods"`
	Preferred   string          `json:"preferred"`
}

// Me returns the authenticated administrator, the session summary and the
// secret-free credential summaries.
func (s *Service) Me(ctx context.Context, sess *SessionInfo) (*MeResult, *Fault) {
	if sess == nil {
		return nil, fault("CO_AUT205", "console session required")
	}
	p, err := s.st.GetPrincipal(ctx, sess.PrincipalID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, fault("CO_AUT205", "console principal is not available")
		}
		return nil, internalFault("principal lookup failed")
	}
	creds, cf := s.ListCredentials(ctx, sess)
	if cf != nil {
		return nil, cf
	}
	methods, preferred := s.loginMethods()
	return &MeResult{
		Principal: PrincipalView{
			ID: p.ID, Name: p.Name, DisplayName: p.DisplayName, Kind: p.Kind,
			IsConsoleAdmin: p.IsConsoleAdmin,
		},
		Session: SessionView{
			ID: sess.ID, AuthMethod: sess.AuthMethod, CreatedAt: sess.CreatedAt,
			LastSeenAt: sess.LastSeenAt, IdleExpiresAt: sess.IdleExpiresAt, MaxExpiresAt: sess.MaxExpiresAt,
		},
		Credentials: creds,
		Methods:     methods,
		Preferred:   preferred,
	}, nil
}
