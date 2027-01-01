package oauth

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Audit action recorded when a used refresh token is presented again.
const AuditActionRefreshReuse = "oauth.token.refresh_reuse"

// pkceVerifierRe accepts an RFC 7636 code_verifier (43..128 unreserved chars).
var pkceVerifierRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// TokenRequest carries the form parameters and request context of POST /token.
type TokenRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	CodeVerifier string
	RefreshToken string
	Scope        string
	ClientAuth   ClientAuth
	DPoPProof    string
	HTTPMethod   string // "POST"
	HTTPURL      string // absolute /token URL used for DPoP htu
}

// TokenResponse is the successful JSON body of POST /token.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	// NextDPoPNonce is a fresh DPoP nonce to send in the DPoP-Nonce response
	// header when the request was DPoP-authenticated (never in the body).
	NextDPoPNonce string `json:"-"`
	// DPoPUsed reports whether the issued tokens are sender-constrained.
	DPoPUsed bool `json:"-"`
}

// ExchangeToken implements POST /token for the authorization_code and
// refresh_token grants. All successful responses are opaque tokens (CSPRNG
// 256-bit) whose SHA-256 hashes are the only values stored.
func (s *Service) ExchangeToken(ctx context.Context, req TokenRequest) (*TokenResponse, *errors.Error) {
	switch req.GrantType {
	case "":
		return nil, oauthErr("SV_REQ101", "grant_type is required")
	case "authorization_code":
		return s.exchangeAuthorizationCode(ctx, req)
	case "refresh_token":
		return s.exchangeRefreshToken(ctx, req)
	default:
		return nil, oauthErr("SV_OAU107", "grant_type is not supported")
	}
}

func (s *Service) accessTTLFor(aud string) int64 {
	if aud == AudienceConsole {
		return s.consoleAccessTTLSec
	}
	return s.accessTTLSec
}

// issueTokens builds the initial token family (access + refresh token) for an
// authorization code exchange.
func (s *Service) issueTokenPair(ctx context.Context, familyID, principalID, clientID, aud, scope, cnfJKT, parentID string, absExpiresAt, now int64) (*TokenResponse, *errors.Error) {
	atID, err := s.ids.New(platform.PrefixToken)
	if err != nil {
		return nil, internalErr("token id generation failed")
	}
	rtID, err := s.ids.New(platform.PrefixToken)
	if err != nil {
		return nil, internalErr("token id generation failed")
	}
	atRaw, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalErr("access token generation failed")
	}
	rtRaw, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalErr("refresh token generation failed")
	}
	ttl := s.accessTTLFor(aud)
	at := store.Token{
		ID: atID, TokenHash: sha256Hex(atRaw), TokenType: store.TokenTypeAccess,
		FamilyID: familyID, ParentTokenID: parentID, ClientID: clientID, PrincipalID: principalID,
		Audience: aud, Scope: scope, CnfJKT: cnfJKT, IssuedAt: now, ExpiresAt: now + ttl,
	}
	rt := store.Token{
		ID: rtID, TokenHash: sha256Hex(rtRaw), TokenType: store.TokenTypeRefresh,
		FamilyID: familyID, ParentTokenID: parentID, ClientID: clientID, PrincipalID: principalID,
		Audience: aud, Scope: scope, CnfJKT: cnfJKT, IssuedAt: now, ExpiresAt: absExpiresAt,
	}
	if err := s.st.CreateTokenFamilyWithTokens(ctx, store.TokenFamily{
		FamilyID: familyID, PrincipalID: principalID, ClientID: clientID, Audience: aud,
		CreatedAt: now, AbsoluteExpiresAt: absExpiresAt,
	}, []store.Token{at, rt}); err != nil {
		return nil, internalErr("token family could not be stored")
	}
	return s.tokenResponse(atRaw, rtRaw, ttl, scope, aud, cnfJKT), nil
}

func (s *Service) tokenResponse(atRaw, rtRaw string, ttl int64, scope, aud, cnfJKT string) *TokenResponse {
	tokenType := "Bearer"
	if cnfJKT != "" {
		tokenType = "DPoP"
	}
	return &TokenResponse{
		AccessToken:  atRaw,
		TokenType:    tokenType,
		ExpiresIn:    ttl,
		RefreshToken: rtRaw,
		Scope:        scope,
		DPoPUsed:     cnfJKT != "",
	}
}

func (s *Service) exchangeAuthorizationCode(ctx context.Context, req TokenRequest) (*TokenResponse, *errors.Error) {
	if strings.TrimSpace(req.Code) == "" {
		return nil, oauthErr("SV_REQ101", "code is required")
	}
	client, cerr := s.AuthenticateClient(ctx, req.ClientAuth)
	if cerr != nil {
		return nil, cerr
	}
	now := s.nowUnix()

	// Verify the DPoP proof BEFORE consuming the authorization code: a proof
	// rejected for a missing/expired nonce (401 SV_OAU208) is retried with the
	// same authorization code, so the code must still be unconsumed.
	cnfJKT := ""
	if strings.TrimSpace(req.DPoPProof) != "" {
		jkt, derr := s.verifyDPoP(ctx, req.DPoPProof, req.HTTPMethod, req.HTTPURL, "")
		if derr != nil {
			return nil, derr
		}
		cnfJKT = jkt
	}

	code, err := s.st.ExchangeAuthCode(ctx, sha256Hex(req.Code), now)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) || store.IsKind(err, store.KindConflict) {
			// Unknown or already used authorization code: 400 invalid_grant.
			return nil, oauthErr("SV_OAU301", "authorization code is invalid or already used")
		}
		return nil, internalErr("authorization code exchange failed")
	}
	if code.ExpiresAt <= now {
		return nil, oauthErr("SV_OAU302", "authorization code has expired")
	}
	if code.ClientID != client.ClientID {
		return nil, oauthErr("SV_OAU101", "authorization code was not issued to this client")
	}
	if req.RedirectURI == "" || req.RedirectURI != code.RedirectURI {
		return nil, oauthErr("SV_OAU101", "redirect_uri does not match the authorization request")
	}
	if !pkceVerifierRe.MatchString(req.CodeVerifier) {
		return nil, oauthErr("SV_OAU102", "PKCE code_verifier is missing or malformed")
	}
	if !constantTimeEqual(sha256Base64URL(req.CodeVerifier), code.CodeChallenge) {
		return nil, oauthErr("SV_OAU102", "PKCE verification failed")
	}

	familyID, err := s.ids.New(platform.PrefixTokenFamily)
	if err != nil {
		return nil, internalErr("token family id generation failed")
	}
	resp, ierr := s.issueTokenPair(ctx, familyID, code.PrincipalID, code.ClientID, code.Resource, code.Scope,
		cnfJKT, "", now+s.absTTLSec, now)
	if ierr != nil {
		return nil, ierr
	}
	_ = s.st.TouchOAuthClient(ctx, client.ClientID, now)
	if cnfJKT != "" {
		if nonce, nerr := s.NewDPoPNonce(ctx); nerr == nil {
			resp.NextDPoPNonce = nonce
		}
	}
	return resp, nil
}

func (s *Service) exchangeRefreshToken(ctx context.Context, req TokenRequest) (*TokenResponse, *errors.Error) {
	if strings.TrimSpace(req.RefreshToken) == "" {
		return nil, oauthErr("SV_REQ101", "refresh_token is required")
	}
	client, cerr := s.AuthenticateClient(ctx, req.ClientAuth)
	if cerr != nil {
		return nil, cerr
	}
	now := s.nowUnix()
	rt, err := s.st.GetTokenByHash(ctx, sha256Hex(req.RefreshToken))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU101", "refresh token is invalid")
		}
		return nil, internalErr("refresh token lookup failed")
	}
	if rt.TokenType != store.TokenTypeRefresh {
		return nil, oauthErr("SV_OAU101", "refresh token is invalid")
	}
	// Zero-second grace: a used refresh token presented again revokes the
	// whole family (every AT and RT) immediately.
	if rt.UsedAt != 0 {
		s.revokeFamilyOnReuse(ctx, rt, "refresh_token_reuse")
		return nil, oauthErr("SV_OAU101", "refresh token reuse detected; the token family has been revoked")
	}
	if rt.RevokedAt != 0 {
		return nil, oauthErr("SV_OAU101", "refresh token has been revoked")
	}
	if rt.ClientID != "" && rt.ClientID != client.ClientID {
		return nil, oauthErr("SV_OAU101", "refresh token was not issued to this client")
	}
	family, ferr := s.st.GetTokenFamily(ctx, rt.FamilyID)
	if ferr != nil {
		if store.IsKind(ferr, store.KindNotFound) {
			return nil, oauthErr("SV_OAU101", "refresh token is invalid")
		}
		return nil, internalErr("token family lookup failed")
	}
	if family.RevokedAt != 0 {
		return nil, oauthErr("SV_OAU101", "token family has been revoked")
	}
	// Absolute family lifetime: no sliding extension, ever.
	if now >= family.AbsoluteExpiresAt || now >= rt.ExpiresAt {
		_ = s.st.RevokeTokenFamily(ctx, family.FamilyID, "absolute_expiry", now)
		return nil, oauthErr("SV_OAU101", "token family has reached its absolute lifetime")
	}

	// DPoP binding: a sender-constrained refresh token requires a proof from
	// the same key; an unbound token may upgrade to DPoP.
	cnfJKT := ""
	if rt.CnfJKT != "" {
		if strings.TrimSpace(req.DPoPProof) == "" {
			return nil, oauthErr("SV_OAU206", "DPoP proof is required for a DPoP-bound refresh token")
		}
		jkt, derr := s.verifyDPoP(ctx, req.DPoPProof, req.HTTPMethod, req.HTTPURL, "")
		if derr != nil {
			return nil, derr
		}
		if !constantTimeEqual(jkt, rt.CnfJKT) {
			return nil, oauthErr("SV_OAU206", "DPoP proof key does not match the token binding")
		}
		cnfJKT = jkt
	} else if strings.TrimSpace(req.DPoPProof) != "" {
		jkt, derr := s.verifyDPoP(ctx, req.DPoPProof, req.HTTPMethod, req.HTTPURL, "")
		if derr != nil {
			return nil, derr
		}
		cnfJKT = jkt
	}

	newScope := rt.Scope
	if strings.TrimSpace(req.Scope) != "" {
		if !validScopeString(req.Scope) || !scopeSubset(req.Scope, rt.Scope) {
			return nil, oauthErr("SV_OAU106", "requested scope exceeds the scope of the refresh token")
		}
		newScope = req.Scope
	}

	// Rotate: mark the presented RT used_at and insert the new AT + RT in one
	// transaction. A lost race is a reuse.
	newATID, err := s.ids.New(platform.PrefixToken)
	if err != nil {
		return nil, internalErr("token id generation failed")
	}
	newRTID, err := s.ids.New(platform.PrefixToken)
	if err != nil {
		return nil, internalErr("token id generation failed")
	}
	newATRaw, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalErr("access token generation failed")
	}
	newRTRaw, err := platform.NewOpaqueToken()
	if err != nil {
		return nil, internalErr("refresh token generation failed")
	}
	ttl := s.accessTTLFor(family.Audience)
	newAT := store.Token{
		ID: newATID, TokenHash: sha256Hex(newATRaw), TokenType: store.TokenTypeAccess,
		FamilyID: family.FamilyID, ParentTokenID: rt.ID, ClientID: rt.ClientID, PrincipalID: family.PrincipalID,
		Audience: family.Audience, Scope: newScope, CnfJKT: cnfJKT, IssuedAt: now, ExpiresAt: now + ttl,
	}
	newRT := store.Token{
		ID: newRTID, TokenHash: sha256Hex(newRTRaw), TokenType: store.TokenTypeRefresh,
		FamilyID: family.FamilyID, ParentTokenID: rt.ID, ClientID: rt.ClientID, PrincipalID: family.PrincipalID,
		Audience: family.Audience, Scope: newScope, CnfJKT: cnfJKT, IssuedAt: now, ExpiresAt: family.AbsoluteExpiresAt,
	}
	rotated, rerr := s.st.RotateRefreshToken(ctx, rt.ID, now, []store.Token{newAT, newRT})
	if rerr != nil {
		return nil, internalErr("refresh token rotation failed")
	}
	if !rotated {
		s.revokeFamilyOnReuse(ctx, rt, "refresh_token_reuse")
		return nil, oauthErr("SV_OAU101", "refresh token reuse detected; the token family has been revoked")
	}
	_ = s.st.TouchOAuthClient(ctx, client.ClientID, now)
	resp := s.tokenResponse(newATRaw, newRTRaw, ttl, newScope, family.Audience, cnfJKT)
	if cnfJKT != "" {
		if nonce, nerr := s.NewDPoPNonce(ctx); nerr == nil {
			resp.NextDPoPNonce = nonce
		}
	}
	return resp, nil
}

// revokeFamilyOnReuse revokes every token of rt's family and appends the
// audit record (oauth.token.refresh_reuse, outcome failure).
func (s *Service) revokeFamilyOnReuse(ctx context.Context, rt store.Token, reason string) {
	now := s.nowUnix()
	if rt.FamilyID != "" {
		_ = s.st.RevokeTokenFamily(ctx, rt.FamilyID, reason, now)
	}
	detail, _ := json.Marshal(map[string]any{
		"client_id": rt.ClientID,
		"family_id": rt.FamilyID,
	})
	_, _ = s.st.AppendAuditLog(ctx, store.AuditLog{
		TS:         now,
		ActorType:  store.AuditActorSystem,
		ActorID:    rt.ClientID,
		Action:     AuditActionRefreshReuse,
		TargetType: "token_family",
		TargetID:   rt.FamilyID,
		Outcome:    store.AuditOutcomeFailure,
		DetailJSON: string(detail),
	})
}

// RevokeRequest is the form of POST /revoke (RFC 7009).
type RevokeRequest struct {
	Token         string
	TokenTypeHint string
	ClientAuth    ClientAuth
}

// Revoke invalidates an access or refresh token. Revoking a refresh token
// revokes its whole token family (every AT and RT); revoking an access token
// revokes that token. Unknown tokens are a successful no-op (RFC 7009).
func (s *Service) Revoke(ctx context.Context, req RevokeRequest) *errors.Error {
	if strings.TrimSpace(req.Token) == "" {
		return oauthErr("SV_REQ101", "token is required")
	}
	now := s.nowUnix()
	// If the caller presented credentials, they must be valid.
	var authed *ClientInfo
	if req.ClientAuth.ClientID != "" || req.ClientAuth.ClientSecret != "" || req.ClientAuth.Method == "basic" {
		info, aerr := s.AuthenticateClient(ctx, req.ClientAuth)
		if aerr != nil {
			return aerr
		}
		authed = info
	}
	tok, err := s.st.GetTokenByHash(ctx, sha256Hex(req.Token))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil // RFC 7009: unknown tokens answer 200
		}
		return internalErr("token lookup failed")
	}
	if tok.ClientID != "" {
		if authed == nil {
			// A token issued to a client may only be revoked by that client.
			info, aerr := s.AuthenticateClient(ctx, ClientAuth{ClientID: tok.ClientID})
			if aerr != nil {
				return nil
			}
			authed = info
		}
		if authed.ClientID != tok.ClientID {
			return nil // do not disclose or revoke another client's token
		}
	}
	if tok.TokenType == store.TokenTypeRefresh && tok.FamilyID != "" {
		if err := s.st.RevokeTokenFamily(ctx, tok.FamilyID, "revoked", now); err != nil {
			return internalErr("token family revocation failed")
		}
		return nil
	}
	if err := s.st.RevokeTokenByID(ctx, tok.ID, "revoked", now); err != nil {
		return internalErr("token revocation failed")
	}
	return nil
}

// AccessContext is the verified identity of an access token (or static
// bearer token) presented to a protected resource.
type AccessContext struct {
	TokenID     string
	FamilyID    string
	ClientID    string
	PrincipalID string
	Audience    string
	Scope       string
	CnfJKT      string
	ExpiresAt   int64
	Static      bool
}

// DPoPInput is the DPoP proof and request target of a protected-resource call.
type DPoPInput struct {
	Proof  string
	Method string
	URL    string
}

// VerifyAccessToken verifies an opaque OAuth access token for the expected
// audience. expectedAudience is mandatory and must be one of mcp|api|board|
// console; an empty value is refused (fail closed). The audience of the token
// must equal expectedAudience, otherwise 403 SV_AUT202 AUDIENCE_MISMATCH.
//
// Errors: SV_OAU201 (missing token), SV_OAU202 (unknown/expired/revoked),
// SV_AUT202 (audience mismatch), SV_OAU206 / SV_OAU208 (DPoP proof for a
// sender-constrained token).
func (s *Service) VerifyAccessToken(ctx context.Context, raw string, expectedAudience string, dpop DPoPInput) (*AccessContext, *errors.Error) {
	if !isAudience(expectedAudience) {
		return nil, internalErr("expected audience is required")
	}
	if strings.TrimSpace(raw) == "" {
		return nil, oauthErr("SV_OAU201", "access token is missing")
	}
	now := s.nowUnix()
	tok, err := s.st.GetTokenByHash(ctx, sha256Hex(raw))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU202", "access token is invalid")
		}
		return nil, internalErr("access token lookup failed")
	}
	if tok.TokenType != store.TokenTypeAccess {
		return nil, oauthErr("SV_OAU202", "token is not an access token")
	}
	if tok.RevokedAt != 0 || tok.ExpiresAt <= now {
		return nil, oauthErr("SV_OAU202", "access token is expired or revoked")
	}
	if tok.FamilyID != "" {
		family, ferr := s.st.GetTokenFamily(ctx, tok.FamilyID)
		if ferr != nil {
			if store.IsKind(ferr, store.KindNotFound) {
				return nil, oauthErr("SV_OAU202", "access token is invalid")
			}
			return nil, internalErr("token family lookup failed")
		}
		if family.RevokedAt != 0 || now >= family.AbsoluteExpiresAt {
			return nil, oauthErr("SV_OAU202", "token family is revoked or expired")
		}
	}
	if tok.Audience != expectedAudience {
		return nil, oauthErr("SV_AUT202", "token audience does not match this profile")
	}
	if tok.CnfJKT != "" {
		if strings.TrimSpace(dpop.Proof) == "" {
			return nil, oauthErr("SV_OAU206", "DPoP proof is required for this access token")
		}
		jkt, derr := s.verifyDPoP(ctx, dpop.Proof, dpop.Method, dpop.URL, raw)
		if derr != nil {
			return nil, derr
		}
		if !constantTimeEqual(jkt, tok.CnfJKT) {
			return nil, oauthErr("SV_OAU206", "DPoP proof key does not match the token binding")
		}
	}
	return &AccessContext{
		TokenID:     tok.ID,
		FamilyID:    tok.FamilyID,
		ClientID:    tok.ClientID,
		PrincipalID: tok.PrincipalID,
		Audience:    tok.Audience,
		Scope:       tok.Scope,
		CnfJKT:      tok.CnfJKT,
		ExpiresAt:   tok.ExpiresAt,
	}, nil
}

// VerifyStaticBearer verifies a static bearer token (audience mcp). When
// mcp.static_bearer_enabled is false the feature is disabled and the call
// fails with 403 SV_AUT204 FEATURE_DISABLED (layer disabled).
func (s *Service) VerifyStaticBearer(ctx context.Context, raw string) (*AccessContext, *errors.Error) {
	if !s.staticBearerEnabled {
		return nil, oauthErr("SV_AUT204", "static bearer tokens are disabled (mcp.static_bearer_enabled=false)")
	}
	if strings.TrimSpace(raw) == "" {
		return nil, oauthErr("SV_OAU201", "bearer token is missing")
	}
	now := s.nowUnix()
	tok, err := s.st.GetTokenByHash(ctx, sha256Hex(raw))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU202", "bearer token is invalid")
		}
		return nil, internalErr("bearer token lookup failed")
	}
	if tok.TokenType != store.TokenTypeStaticBearer {
		return nil, oauthErr("SV_OAU202", "bearer token is invalid")
	}
	if tok.RevokedAt != 0 || tok.ExpiresAt <= now {
		return nil, oauthErr("SV_OAU202", "bearer token is expired or revoked")
	}
	if tok.Audience != AudienceMCP {
		return nil, oauthErr("SV_AUT202", "static bearer tokens are restricted to aud=mcp")
	}
	return &AccessContext{
		TokenID:     tok.ID,
		PrincipalID: tok.PrincipalID,
		Audience:    tok.Audience,
		Scope:       tok.Scope,
		ExpiresAt:   tok.ExpiresAt,
		Static:      true,
	}, nil
}

// VerifyAPIToken verifies a credential presented to the API Profile: an OAuth
// access token with aud=api (DPoP enforced when the token is sender
// constrained) or a principal token (static_bearer) issued with audience api.
// A token of any other type or audience is refused (SV_OAU202 / SV_AUT202).
func (s *Service) VerifyAPIToken(ctx context.Context, raw string, dpop DPoPInput) (*AccessContext, *errors.Error) {
	return s.verifyProfileToken(ctx, raw, AudienceAPI, dpop)
}

// VerifyMCPToken verifies a credential presented to the MCP Profile: an OAuth
// access token with aud=mcp (DPoP enforced when the token is sender
// constrained) or a static bearer principal token with aud=mcp. Static
// bearer tokens are accepted only while mcp.static_bearer_enabled is true;
// when it is false a static bearer is refused with 403 SV_AUT204
// FEATURE_DISABLED (layer disabled). Any token of another audience is refused
// with 403 SV_AUT202 AUDIENCE_MISMATCH (PR-16).
func (s *Service) VerifyMCPToken(ctx context.Context, raw string, dpop DPoPInput) (*AccessContext, *errors.Error) {
	if strings.TrimSpace(raw) == "" {
		return nil, oauthErr("SV_OAU201", "access token is missing")
	}
	now := s.nowUnix()
	tok, err := s.st.GetTokenByHash(ctx, sha256Hex(raw))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU202", "access token is invalid")
		}
		return nil, internalErr("access token lookup failed")
	}
	switch tok.TokenType {
	case store.TokenTypeAccess:
		return s.VerifyAccessToken(ctx, raw, AudienceMCP, dpop)
	case store.TokenTypeStaticBearer:
		if !s.staticBearerEnabled {
			return nil, oauthErr("SV_AUT204", "static bearer tokens are disabled (mcp.static_bearer_enabled=false)")
		}
		if tok.RevokedAt != 0 || tok.ExpiresAt <= now {
			return nil, oauthErr("SV_OAU202", "static bearer token is expired or revoked")
		}
		if tok.Audience != AudienceMCP {
			return nil, oauthErr("SV_AUT202", "token audience does not match this profile")
		}
		return &AccessContext{
			TokenID:     tok.ID,
			PrincipalID: tok.PrincipalID,
			Audience:    tok.Audience,
			Scope:       tok.Scope,
			ExpiresAt:   tok.ExpiresAt,
			Static:      true,
		}, nil
	default:
		return nil, oauthErr("SV_OAU202", "access token is invalid")
	}
}

// VerifyBoardToken verifies a credential presented to the Board Profile: an
// OAuth access token with aud=board (DPoP enforced when sender constrained) or
// a principal token issued with audience board. Any other audience is refused
// with SV_AUT202.
func (s *Service) VerifyBoardToken(ctx context.Context, raw string, dpop DPoPInput) (*AccessContext, *errors.Error) {
	return s.verifyProfileToken(ctx, raw, AudienceBoard, dpop)
}

// verifyProfileToken is the shared Audience-separated verification for the
// API and Board Profiles.
func (s *Service) verifyProfileToken(ctx context.Context, raw, audience string, dpop DPoPInput) (*AccessContext, *errors.Error) {
	if strings.TrimSpace(raw) == "" {
		return nil, oauthErr("SV_OAU201", "access token is missing")
	}
	now := s.nowUnix()
	tok, err := s.st.GetTokenByHash(ctx, sha256Hex(raw))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU202", "access token is invalid")
		}
		return nil, internalErr("access token lookup failed")
	}
	switch tok.TokenType {
	case store.TokenTypeAccess:
		return s.VerifyAccessToken(ctx, raw, audience, dpop)
	case store.TokenTypeStaticBearer:
		if tok.RevokedAt != 0 || tok.ExpiresAt <= now {
			return nil, oauthErr("SV_OAU202", "principal token is expired or revoked")
		}
		if tok.Audience != audience {
			return nil, oauthErr("SV_AUT202", "token audience does not match this profile")
		}
		return &AccessContext{
			TokenID:     tok.ID,
			PrincipalID: tok.PrincipalID,
			Audience:    tok.Audience,
			Scope:       tok.Scope,
			ExpiresAt:   tok.ExpiresAt,
			Static:      true,
		}, nil
	default:
		return nil, oauthErr("SV_OAU202", "access token is invalid")
	}
}
