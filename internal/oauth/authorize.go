package oauth

import (
	"context"
	"regexp"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Authorize request statuses (oauth_authorize_requests.status).
const (
	AuthRequestIssued      = "issued"
	AuthRequestLookedUp    = "looked_up"
	AuthRequestApproved    = "approved"
	AuthRequestDenied      = "denied"
	AuthRequestExpired     = "expired"
	AuthRequestInvalidated = "invalidated"
	AuthRequestConsumed    = "consumed"
)

// The eight-digit approval code: exactly eight decimal digits, zero allowed
// as the first digit (platform.NewCode8 generates it uniformly with CSPRNG).
var code8Re = regexp.MustCompile(`^[0-9]{8}$`)

// PKCE S256 code_challenge: 43 base64url characters (SHA-256, unpadded).
var pkceChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// AuthorizeInput is the validated query of GET /authorize.
type AuthorizeInput struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
}

// AuthorizeResult is what GET /authorize shows once and never stores in
// plaintext: the 8-digit code (display) and the waiting cookie value.
type AuthorizeResult struct {
	RequestID   string
	Code        string // 8 digits; displayed once on the waiting page only
	WaitCookie  string // raw cookie value; only its SHA-256 is stored
	ExpiresAt   int64
	ClientName  string
	Audience    string
	Scope       string
	RedirectURI string
}

// BeginAuthorize validates an authorization request, stores it with an
// 8-digit approval code (HMAC-SHA-256 only) and a hashed waiting-cookie
// value, and returns the plaintext code and cookie for one-time display.
//
// Every validation failure is returned as a direct JSON error (never a
// redirect to redirect_uri): redirect_uri mismatch SV_OAU104, response_type
// SV_OAU105, PKCE plain/missing SV_OAU102, console resource/scope for
// DCR / CIMD clients SV_OAU106, unapproved DCR client SV_OAU203, CIMD fetch
// failure SV_OAU103, CIMD console scope SV_OAU109.
func (s *Service) BeginAuthorize(ctx context.Context, in AuthorizeInput) (*AuthorizeResult, *errors.Error) {
	client, ierr := s.ResolveClient(ctx, in.ClientID)
	if ierr != nil {
		return nil, ierr
	}
	if client.RegistrationStatus != store.OAuthStatusApproved {
		return nil, oauthErr("SV_OAU203", "client registration is not approved")
	}

	// RFC 8707 resource → audience.
	aud, rerr := s.NormalizeResource(in.Resource)
	if rerr != nil {
		return nil, rerr
	}
	if aud == AudienceConsole && !(client.IsTrustedConsole && client.RegistrationMethod == store.OAuthMethodPreRegistered) {
		// Deliberate boundary violation handling: JSON 400 SV_OAU106 with no
		// redirect and no authorization code. (Spec §1, three branches.)
		return nil, oauthErr("SV_OAU106", "only pre-registered trusted console clients may request the console audience")
	}

	// redirect_uri must match a registered URI exactly; mismatch never redirects.
	if in.RedirectURI == "" || !containsString(client.RedirectURIs, in.RedirectURI) {
		return nil, oauthErr("SV_OAU104", "redirect_uri does not match a registered redirect URI")
	}

	if in.ResponseType != "code" {
		return nil, oauthErr("SV_OAU105", "response_type must be code")
	}

	// PKCE S256 is mandatory for every client; plain is rejected.
	if in.CodeChallenge == "" || in.CodeChallengeMethod != "S256" || !pkceChallengeRe.MatchString(in.CodeChallenge) {
		return nil, oauthErr("SV_OAU102", "PKCE code_challenge with code_challenge_method=S256 is required")
	}

	scope := strings.TrimSpace(in.Scope)
	if scope == "" {
		scope = client.Scope
	}
	if !validScopeString(scope) {
		return nil, oauthErr("SV_OAU106", "scope is malformed")
	}
	if hasConsoleScope(scope) && !client.IsTrustedConsole {
		return nil, oauthErr("SV_OAU106", "console scopes are only available to trusted console clients")
	}
	if client.Scope != "" && !scopeSubset(scope, client.Scope) {
		return nil, oauthErr("SV_OAU106", "requested scope exceeds the scope registered for this client")
	}

	now := s.nowUnix()
	expiresAt := now + s.codeTTLSec
	for attempt := 0; attempt < 8; attempt++ {
		code, err := platform.NewCode8()
		if err != nil {
			return nil, internalErr("approval code generation failed")
		}
		if !code8Re.MatchString(code) {
			continue
		}
		requestID, err := s.ids.New(platform.PrefixAuthRequest)
		if err != nil {
			return nil, internalErr("authorization request id generation failed")
		}
		waitCookie, err := platform.NewNonce(32)
		if err != nil {
			return nil, internalErr("waiting cookie generation failed")
		}
		row := store.AuthorizeRequest{
			RequestID:           requestID,
			CodeHMAC:            s.codeHMAC(code),
			ClientID:            client.ClientID,
			RedirectURI:         in.RedirectURI,
			RedirectHost:        redirectHostOf(in.RedirectURI),
			Resource:            aud,
			Scope:               scope,
			State:               in.State,
			CodeChallenge:       in.CodeChallenge,
			CodeChallengeMethod: "S256",
			Status:              AuthRequestIssued,
			WaitCookieHash:      sha256Hex(waitCookie),
			CreatedAt:           now,
			ExpiresAt:           expiresAt,
		}
		err = s.st.CreateAuthorizeRequest(ctx, row)
		if err == nil {
			return &AuthorizeResult{
				RequestID:   requestID,
				Code:        code,
				WaitCookie:  waitCookie,
				ExpiresAt:   expiresAt,
				ClientName:  client.ClientName,
				Audience:    aud,
				Scope:       scope,
				RedirectURI: in.RedirectURI,
			}, nil
		}
		if store.IsKind(err, store.KindConstraint) {
			// Extremely unlikely code_hmac collision: redraw the code.
			continue
		}
		return nil, internalErr("authorization request could not be stored")
	}
	return nil, internalErr("approval code could not be allocated")
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// Decision is an owner decision on a pending 8-digit authorization request.
// The Console API of PR-08 calls DecideAuthorization after its reauth check.
type Decision struct {
	RequestID string
	Approve   bool
	DecidedBy string // admin principal id that performed the decision
	Reason    string
}

// DecideAuthorization transitions a pending authorization request to approved
// or denied (single use). Errors: 404 SV_OAU301 when the request does not
// exist, 409 SV_APR401 when already decided, 410 SV_OAU302 when expired or
// invalidated.
func (s *Service) DecideAuthorization(ctx context.Context, d Decision) *errors.Error {
	if strings.TrimSpace(d.RequestID) == "" {
		return oauthErr("SV_OAU301", "authorization request does not exist")
	}
	req, err := s.st.GetAuthorizeRequest(ctx, d.RequestID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return oauthErr("SV_OAU301", "authorization request does not exist")
		}
		return internalErr("authorization request lookup failed")
	}
	now := s.nowUnix()
	switch req.Status {
	case AuthRequestApproved, AuthRequestDenied, AuthRequestConsumed:
		return oauthErr("SV_APR401", "authorization request was already decided")
	case AuthRequestExpired, AuthRequestInvalidated:
		return oauthErr("SV_OAU302", "authorization request has expired")
	}
	if req.DecidedAt != 0 || req.DeliveredAt != 0 {
		return oauthErr("SV_APR401", "authorization request was already decided")
	}
	if now >= req.ExpiresAt {
		_ = s.st.ExpireAuthorizeRequest(ctx, req.RequestID, now)
		return oauthErr("SV_OAU302", "authorization request has expired")
	}
	if req.Status != AuthRequestIssued && req.Status != AuthRequestLookedUp {
		return oauthErr("SV_OAU302", "authorization request is no longer pending")
	}
	if d.Approve {
		if strings.TrimSpace(d.DecidedBy) == "" {
			return oauthErr("SV_REQ102", "decided_by principal is required for approval")
		}
		if _, perr := s.st.GetPrincipal(ctx, d.DecidedBy); perr != nil {
			if store.IsKind(perr, store.KindNotFound) {
				return oauthErr("SV_REQ102", "decided_by principal does not exist")
			}
			return internalErr("principal lookup failed")
		}
	}
	changed, derr := s.st.DecideAuthorizeRequest(ctx, req.RequestID, d.Approve, d.DecidedBy, d.Reason, now)
	if derr != nil {
		return internalErr("authorization decision could not be stored")
	}
	if !changed {
		// Lost a race: decide why the transition did not apply.
		cur, gerr := s.st.GetAuthorizeRequest(ctx, req.RequestID)
		if gerr == nil && cur.DecidedAt != 0 {
			return oauthErr("SV_APR401", "authorization request was already decided")
		}
		return oauthErr("SV_OAU302", "authorization request has expired")
	}
	return nil
}

// StatusInput is the GET /authorize/status query together with the waiting
// cookie value and the RFC 9207 issuer (public_url).
type StatusInput struct {
	RequestID  string
	WaitCookie string
	Issuer     string
}

// StatusResult is the status document of GET /authorize/status.
type StatusResult struct {
	Status       string `json:"status"` // pending | approved | denied | expired
	RemainingSec int64  `json:"remaining_sec,omitempty"`
	Location     string `json:"location,omitempty"`
}

// AuthorizationStatus returns the state of a pending authorization request.
// The waiting cookie must match the request's stored SHA-256 hash; a missing,
// unknown or mismatched cookie (and any request whose result was already
// delivered) is indistinguishable from a nonexistent request: 404 SV_OAU301.
//
// An approved or denied result is delivered exactly once: the first call
// returns the Location (approved: redirect_uri?code=...&state=...&iss=...;
// denied: redirect_uri?error=access_denied&state=...&iss=...), after which the
// waiting session is invalid.
func (s *Service) AuthorizationStatus(ctx context.Context, in StatusInput) (*StatusResult, *errors.Error) {
	if strings.TrimSpace(in.RequestID) == "" || in.WaitCookie == "" {
		return nil, oauthErr("SV_OAU301", "authorization request does not exist")
	}
	req, err := s.st.GetAuthorizeRequest(ctx, in.RequestID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU301", "authorization request does not exist")
		}
		return nil, internalErr("authorization request lookup failed")
	}
	if !constantTimeEqual(sha256Hex(in.WaitCookie), req.WaitCookieHash) {
		return nil, oauthErr("SV_OAU301", "authorization request does not exist")
	}
	if req.DeliveredAt != 0 || req.Status == AuthRequestConsumed {
		// Result already delivered: the waiting session is invalid.
		return nil, oauthErr("SV_OAU301", "authorization request does not exist")
	}
	now := s.nowUnix()
	issuer := strings.TrimRight(strings.TrimSpace(in.Issuer), "/")
	if issuer == "" {
		issuer = s.publicURL
	}
	if issuer == "" {
		issuer = "https://localhost"
	}

	switch req.Status {
	case AuthRequestIssued, AuthRequestLookedUp:
		if now >= req.ExpiresAt {
			_ = s.st.ExpireAuthorizeRequest(ctx, req.RequestID, now)
			return &StatusResult{Status: "expired"}, nil
		}
		return &StatusResult{Status: "pending", RemainingSec: req.ExpiresAt - now}, nil
	case AuthRequestApproved:
		codeRaw, cerr := platform.NewOpaqueToken()
		if cerr != nil {
			return nil, internalErr("authorization code generation failed")
		}
		codeHash := sha256Hex(codeRaw)
		code := store.AuthCode{
			CodeHash:      codeHash,
			RequestID:     req.RequestID,
			ClientID:      req.ClientID,
			PrincipalID:   req.DecidedBy,
			Resource:      req.Resource,
			Scope:         req.Scope,
			RedirectURI:   req.RedirectURI,
			CodeChallenge: req.CodeChallenge,
			CreatedAt:     now,
			ExpiresAt:     now + s.authCodeTTLSec,
		}
		delivered, derr := s.st.DeliverAuthorizedRequest(ctx, req.RequestID, now, code)
		if derr != nil {
			if store.IsKind(derr, store.KindNotFound) {
				return nil, oauthErr("SV_OAU301", "authorization request does not exist")
			}
			return nil, internalErr("authorization result could not be delivered")
		}
		if !delivered {
			return nil, oauthErr("SV_OAU301", "authorization request does not exist")
		}
		loc, ok := buildRedirectResponse(req.RedirectURI, map[string]string{
			"code":  codeRaw,
			"state": req.State,
			"iss":   issuer,
		}, []string{"code", "state", "iss"})
		if !ok {
			return nil, internalErr("redirect response could not be built")
		}
		return &StatusResult{Status: "approved", Location: loc}, nil
	case AuthRequestDenied:
		delivered, derr := s.st.DeliverDeniedRequest(ctx, req.RequestID, now)
		if derr != nil {
			return nil, internalErr("authorization result could not be delivered")
		}
		if !delivered {
			return nil, oauthErr("SV_OAU301", "authorization request does not exist")
		}
		loc, ok := buildRedirectResponse(req.RedirectURI, map[string]string{
			"error": "access_denied",
			"state": req.State,
			"iss":   issuer,
		}, []string{"error", "state", "iss"})
		if !ok {
			return nil, internalErr("redirect response could not be built")
		}
		return &StatusResult{Status: "denied", Location: loc}, nil
	default:
		// expired, invalidated
		return &StatusResult{Status: "expired"}, nil
	}
}
