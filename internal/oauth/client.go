package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// DCRRequest is a dynamic client registration request body (RFC 7591).
type DCRRequest struct {
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Resource                string   `json:"resource,omitempty"`
	// RawJSON is the original request body stored as metadata_json.
	RawJSON string `json:"-"`
}

// DCRResponse is the 201 Created response of POST /register.
type DCRResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RegistrationStatus      string   `json:"registration_status"`
}

// normalizeGrantTypes applies the DCR default (authorization_code +
// refresh_token) and rejects anything else.
func normalizeGrantTypes(in []string) ([]string, *errors.Error) {
	if len(in) == 0 {
		return []string{"authorization_code", "refresh_token"}, nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, g := range in {
		if g != "authorization_code" && g != "refresh_token" {
			return nil, oauthErr("SV_OAU109", "grant_types may only contain authorization_code and refresh_token")
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, nil
}

// normalizeResponseTypes applies the DCR default (code) and rejects anything else.
func normalizeResponseTypes(in []string) ([]string, *errors.Error) {
	if len(in) == 0 {
		return []string{"code"}, nil
	}
	out := make([]string, 0, len(in))
	for _, r := range in {
		if r != "code" {
			return nil, oauthErr("SV_OAU109", "response_types may only contain code")
		}
		out = append(out, r)
	}
	return out, nil
}

func normalizeAuthMethod(in string) (string, *errors.Error) {
	if in == "" {
		return "none", nil
	}
	switch in {
	case "none", "client_secret_basic", "client_secret_post":
		return in, nil
	}
	return "", oauthErr("SV_OAU109", "token_endpoint_auth_method is not supported")
}

func redirectHostsOf(uris []string) []string {
	out := make([]string, 0, len(uris))
	seen := map[string]bool{}
	for _, u := range uris {
		h := redirectHostOf(u)
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// RegisterDCR implements POST /register (RFC 7591 dynamic client
// registration, deprecated compatibility mode). The dcr_mode policy is:
//
//	disabled             → 403 SV_OAU203
//	approval_required    → 201 with registration_status "pending_approval"
//	open                 → 201 with registration_status "approved"
//	initial_access_token → bearer initial access token required (401 SV_OAU201
//	                       when missing or invalid), then approved
//
// Requesting the console audience or a console-family scope is rejected with
// 400 SV_OAU106 (JSON response).
func (s *Service) RegisterDCR(ctx context.Context, req DCRRequest, initialAccessToken string) (*DCRResponse, *errors.Error) {
	switch s.dcrMode {
	case "disabled":
		return nil, oauthErr("SV_OAU203", "dynamic client registration is disabled (oauth.dcr_mode=disabled)")
	case "approval_required", "open":
		// no initial access token requirement
	case "initial_access_token":
		if strings.TrimSpace(initialAccessToken) == "" {
			return nil, oauthErr("SV_OAU201", "initial access token is required")
		}
		sum := sha256.Sum256([]byte(initialAccessToken))
		if !s.hasIAT || subtle.ConstantTimeCompare(sum[:], s.iatHash[:]) != 1 {
			return nil, oauthErr("SV_OAU201", "initial access token is invalid")
		}
	default:
		return nil, oauthErr("SV_OAU203", "dynamic client registration is disabled")
	}

	// Console audience separation: DCR clients can never receive aud=console.
	if isConsoleResourceHint(req.Resource) {
		return nil, oauthErr("SV_OAU106", "DCR clients must not request the console resource")
	}
	if hasConsoleScope(req.Scope) {
		return nil, oauthErr("SV_OAU106", "DCR clients must not request console scopes")
	}

	name := strings.TrimSpace(req.ClientName)
	if name == "" || len(name) > 200 {
		return nil, oauthErr("SV_OAU109", "client_name is required and must be at most 200 characters")
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 20 {
		return nil, oauthErr("SV_OAU108", "redirect_uris must list between 1 and 20 URIs")
	}
	for _, uri := range req.RedirectURIs {
		if !validateRedirectURI(uri) {
			return nil, oauthErr("SV_OAU108", "redirect_uris contains an invalid URI")
		}
	}
	if req.ClientURI != "" {
		u, err := url.Parse(req.ClientURI)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, oauthErr("SV_OAU109", "client_uri must be an https URL")
		}
	}
	if !validScopeString(req.Scope) {
		return nil, oauthErr("SV_OAU109", "scope is malformed")
	}
	grants, gerr := normalizeGrantTypes(req.GrantTypes)
	if gerr != nil {
		return nil, gerr
	}
	responses, rerr := normalizeResponseTypes(req.ResponseTypes)
	if rerr != nil {
		return nil, rerr
	}
	authMethod, aerr := normalizeAuthMethod(req.TokenEndpointAuthMethod)
	if aerr != nil {
		return nil, aerr
	}

	now := s.nowUnix()
	// Auto-cleanup of expired pending registrations (24h TTL).
	if _, err := s.st.DeleteExpiredPendingOAuthClients(ctx, now); err != nil {
		return nil, internalErr("oauth client cleanup failed")
	}
	if n, err := s.st.CountOAuthClients(ctx, store.OAuthMethodDCR); err != nil {
		return nil, internalErr("oauth client count failed")
	} else if n >= DefaultMaxDCRClients {
		return nil, oauthErr("SV_OAU203", "dynamic client registration limit reached")
	}

	clientID, err := s.ids.New(platform.PrefixOAuthClient)
	if err != nil {
		return nil, internalErr("client id generation failed")
	}
	var secret, secretHash string
	if authMethod != "none" {
		secret, err = platform.NewOpaqueToken()
		if err != nil {
			return nil, internalErr("client secret generation failed")
		}
		secretHash = sha256Hex(secret)
	}
	status := store.OAuthStatusApproved
	var expiresAt, approvedAt int64
	approvedAt = now
	if s.dcrMode == "approval_required" {
		status = store.OAuthStatusPendingApproval
		expiresAt = now + s.dcrPendingTTLSec
		approvedAt = 0
	}
	client := store.OAuthClient{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		ClientName:              name,
		ClientURI:               req.ClientURI,
		RedirectURIs:            append([]string(nil), req.RedirectURIs...),
		RedirectHosts:           redirectHostsOf(req.RedirectURIs),
		GrantTypes:              grants,
		ResponseTypes:           responses,
		Scope:                   req.Scope,
		TokenEndpointAuthMethod: authMethod,
		RegistrationMethod:      store.OAuthMethodDCR,
		RegistrationStatus:      status,
		IsTrustedConsole:        false,
		MetadataJSON:            req.RawJSON,
		CreatedAt:               now,
		ExpiresAt:               expiresAt,
		ApprovedAt:              approvedAt,
	}
	if err := s.st.CreateOAuthClient(ctx, client); err != nil {
		return nil, internalErr("oauth client could not be stored")
	}
	return &DCRResponse{
		ClientID:                clientID,
		ClientSecret:            secret,
		ClientIDIssuedAt:        now,
		ClientName:              name,
		RedirectURIs:            client.RedirectURIs,
		GrantTypes:              grants,
		ResponseTypes:           responses,
		Scope:                   req.Scope,
		TokenEndpointAuthMethod: authMethod,
		RegistrationStatus:      status,
	}, nil
}

// ClientInfo is the resolved client used by /authorize and /token.
type ClientInfo struct {
	ClientID                string
	ClientName              string
	RedirectURIs            []string
	RedirectHosts           []string
	GrantTypes              []string
	ResponseTypes           []string
	Scope                   string
	TokenEndpointAuthMethod string
	RegistrationMethod      string
	RegistrationStatus      string
	IsTrustedConsole        bool
	secretHash              string
}

func clientInfoFromStore(c store.OAuthClient) *ClientInfo {
	return &ClientInfo{
		ClientID:                c.ClientID,
		ClientName:              c.ClientName,
		RedirectURIs:            c.RedirectURIs,
		RedirectHosts:           c.RedirectHosts,
		GrantTypes:              c.GrantTypes,
		ResponseTypes:           c.ResponseTypes,
		Scope:                   c.Scope,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		RegistrationMethod:      c.RegistrationMethod,
		RegistrationStatus:      c.RegistrationStatus,
		IsTrustedConsole:        c.IsTrustedConsole,
		secretHash:              c.ClientSecretHash,
	}
}

func looksLikeURLClientID(clientID string) bool {
	return strings.Contains(clientID, "://") || strings.HasPrefix(clientID, "http:")
}

// ResolveClient resolves a client_id: a pre-registered or DCR client from the
// database, or a CIMD URL whose metadata document is fetched, validated and
// cached.
func (s *Service) ResolveClient(ctx context.Context, clientID string) (*ClientInfo, *errors.Error) {
	if strings.TrimSpace(clientID) == "" {
		return nil, oauthErr("SV_OAU205", "client_id is required")
	}
	if looksLikeURLClientID(clientID) {
		return s.resolveCIMDClient(ctx, clientID)
	}
	c, err := s.st.GetOAuthClient(ctx, clientID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("SV_OAU205", "client is not registered")
		}
		return nil, internalErr("oauth client lookup failed")
	}
	return clientInfoFromStore(c), nil
}

// resolveCIMDClient fetches (or reuses the cached) CIMD document for a
// client_id URL and mirrors it into oauth_clients.
func (s *Service) resolveCIMDClient(ctx context.Context, clientIDURL string) (*ClientInfo, *errors.Error) {
	if !s.cimdEnabled {
		return nil, oauthErr("SV_OAU203", "CIMD clients are disabled (oauth.cimd_enabled=false)")
	}
	if verr := validateCIMDURL(clientIDURL); verr != nil {
		return nil, verr
	}
	now := s.nowUnix()
	var doc cimdDocument
	cached, cerr := s.st.GetCIMDCache(ctx, clientIDURL)
	usedCache := false
	if cerr == nil && cached.ExpiresAt > now {
		if json.Unmarshal([]byte(cached.MetadataJSON), &doc) == nil && validateCIMDDocument(&doc, clientIDURL) == nil {
			usedCache = true
		}
	}
	if !usedCache {
		// Canonicalize the fetch target through cimd_cache: record the
		// validated client_id URL as a pending fetch row (expires_at = 0),
		// read it back and fetch only that stored, re-validated value. The
		// outbound request therefore never uses the raw request parameter and
		// every fetch has a database record before it happens.
		if err := s.st.PutCIMDCache(ctx, store.CIMDCacheEntry{
			ClientIDURL: clientIDURL, MetadataJSON: "", FetchedAt: now, ExpiresAt: 0,
		}); err != nil {
			return nil, internalErr("cimd fetch reservation failed")
		}
		pending, perr := s.st.GetCIMDCache(ctx, clientIDURL)
		if perr != nil {
			_ = s.st.DeleteCIMDCache(ctx, clientIDURL)
			return nil, internalErr("cimd fetch reservation could not be read")
		}
		target := pending.ClientIDURL
		if verr := validateCIMDURL(target); verr != nil {
			_ = s.st.DeleteCIMDCache(ctx, clientIDURL)
			return nil, verr
		}
		fetched, raw, etag, ferr := s.cimd.fetch(ctx, target)
		if ferr != nil {
			_ = s.st.DeleteCIMDCache(ctx, clientIDURL)
			return nil, ferr
		}
		doc = fetched
		if err := s.st.PutCIMDCache(ctx, store.CIMDCacheEntry{
			ClientIDURL: clientIDURL, MetadataJSON: raw, ETag: etag,
			FetchedAt: now, ExpiresAt: now + s.cimd.cacheTTL,
		}); err != nil {
			// Cache writes are best effort; the validated document is still used.
			s.logger.Warn("oauth: cimd cache write failed")
		}
	}

	redirectHosts := redirectHostsOf(doc.RedirectURIs)
	_, gerr := s.st.GetOAuthClient(ctx, clientIDURL)
	if gerr != nil {
		if !store.IsKind(gerr, store.KindNotFound) {
			return nil, internalErr("oauth client lookup failed")
		}
		rawMeta, _ := json.Marshal(doc)
		row := store.OAuthClient{
			ClientID:                clientIDURL,
			ClientName:              doc.ClientName,
			ClientURI:               doc.ClientURI,
			RedirectURIs:            doc.RedirectURIs,
			RedirectHosts:           redirectHosts,
			GrantTypes:              doc.GrantTypes,
			ResponseTypes:           doc.ResponseTypes,
			Scope:                   doc.Scope,
			TokenEndpointAuthMethod: "none",
			RegistrationMethod:      store.OAuthMethodCIMD,
			RegistrationStatus:      store.OAuthStatusApproved,
			IsTrustedConsole:        false,
			MetadataJSON:            string(rawMeta),
			CreatedAt:               now,
			ApprovedAt:              now,
			LastUsedAt:              now,
		}
		if err := s.st.CreateOAuthClient(ctx, row); err != nil {
			// A concurrent first use may have inserted the row; make sure it
			// is readable before continuing.
			if _, rerr := s.st.GetOAuthClient(ctx, clientIDURL); rerr != nil {
				return nil, internalErr("oauth client could not be stored")
			}
		}
	} else {
		_ = s.st.TouchOAuthClient(ctx, clientIDURL, now)
	}
	return &ClientInfo{
		ClientID:                clientIDURL,
		ClientName:              doc.ClientName,
		RedirectURIs:            doc.RedirectURIs,
		RedirectHosts:           redirectHosts,
		GrantTypes:              doc.GrantTypes,
		ResponseTypes:           doc.ResponseTypes,
		Scope:                   doc.Scope,
		TokenEndpointAuthMethod: "none",
		RegistrationMethod:      store.OAuthMethodCIMD,
		RegistrationStatus:      store.OAuthStatusApproved,
		IsTrustedConsole:        false,
	}, nil
}

// ClientAuth carries the credentials presented at /token or /revoke.
type ClientAuth struct {
	ClientID     string
	ClientSecret string
	Method       string // "basic", "post" or "" (none)
}

// AuthenticateClient verifies client credentials for the token and
// revocation endpoints. Unapproved DCR clients are rejected with 401
// SV_OAU205 (invalid_client).
func (s *Service) AuthenticateClient(ctx context.Context, auth ClientAuth) (*ClientInfo, *errors.Error) {
	if strings.TrimSpace(auth.ClientID) == "" {
		return nil, oauthErr("SV_OAU205", "client authentication is required")
	}
	info, ierr := s.ResolveClient(ctx, auth.ClientID)
	if ierr != nil {
		if ierr.Code == "SV_OAU205" {
			return nil, oauthErr("SV_OAU205", "client is not registered")
		}
		return nil, ierr
	}
	if info.RegistrationStatus != store.OAuthStatusApproved {
		return nil, oauthErr("SV_OAU205", "client registration is not approved")
	}
	switch info.TokenEndpointAuthMethod {
	case "none":
		// Public client: no secret is expected.
		if auth.ClientSecret != "" {
			return nil, oauthErr("SV_OAU205", "public clients must not send a client_secret")
		}
		if auth.Method == "basic" {
			return nil, oauthErr("SV_OAU205", "public clients authenticate with client_id only")
		}
	case "client_secret_basic":
		if auth.Method != "basic" || auth.ClientSecret == "" {
			return nil, oauthErr("SV_OAU205", "client_secret_basic authentication is required")
		}
		if !secretMatches(info.secretHash, auth.ClientSecret) {
			return nil, oauthErr("SV_OAU205", "client_secret is invalid")
		}
	case "client_secret_post":
		if auth.Method != "post" || auth.ClientSecret == "" {
			return nil, oauthErr("SV_OAU205", "client_secret_post authentication is required")
		}
		if !secretMatches(info.secretHash, auth.ClientSecret) {
			return nil, oauthErr("SV_OAU205", "client_secret is invalid")
		}
	default:
		return nil, oauthErr("SV_OAU205", "unsupported client authentication method")
	}
	return info, nil
}

func secretMatches(storedHash, secret string) bool {
	if storedHash == "" {
		return false
	}
	got := sha256Hex(secret)
	return constantTimeEqualHex(storedHash, got)
}

func constantTimeEqualHex(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
