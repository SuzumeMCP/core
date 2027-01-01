package oauth

import (
	"context"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// ClientView is the Console API view of an OAuth client. The secret hash is
// never serialized; ClientSecret is only filled once when a secret is issued
// (creation or rotation).
type ClientView struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	RedirectHosts           []string `json:"redirect_hosts"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RegistrationMethod      string   `json:"registration_method"`
	RegistrationStatus      string   `json:"registration_status"`
	IsTrustedConsole        bool     `json:"is_trusted_console"`
	HasSecret               bool     `json:"has_secret"`
	CreatedAt               int64    `json:"created_at"`
	ApprovedAt              int64    `json:"approved_at,omitempty"`
	ApprovedBy              string   `json:"approved_by,omitempty"`
	LastUsedAt              int64    `json:"last_used_at,omitempty"`
	ClientSecret            string   `json:"client_secret,omitempty"`
}

// ClientCreateInput is the POST /console/v0/oauth/clients body.
type ClientCreateInput struct {
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	IsTrustedConsole        bool     `json:"is_trusted_console,omitempty"`
}

// ClientUpdateInput is the PUT /console/v0/oauth/clients/{id} body. Omitted
// (nil) fields keep their current value; rotate_secret=true issues a new
// client_secret and returns it once.
type ClientUpdateInput struct {
	ClientName              *string   `json:"client_name,omitempty"`
	ClientURI               *string   `json:"client_uri,omitempty"`
	RedirectURIs            *[]string `json:"redirect_uris,omitempty"`
	GrantTypes              *[]string `json:"grant_types,omitempty"`
	ResponseTypes           *[]string `json:"response_types,omitempty"`
	Scope                   *string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod *string   `json:"token_endpoint_auth_method,omitempty"`
	IsTrustedConsole        *bool     `json:"is_trusted_console,omitempty"`
	RotateSecret            bool      `json:"rotate_secret,omitempty"`
}

func clientView(c store.OAuthClient) ClientView {
	return ClientView{
		ClientID:                c.ClientID,
		ClientName:              c.ClientName,
		ClientURI:               c.ClientURI,
		RedirectURIs:            nonNilStrings(c.RedirectURIs),
		RedirectHosts:           nonNilStrings(c.RedirectHosts),
		GrantTypes:              nonNilStrings(c.GrantTypes),
		ResponseTypes:           nonNilStrings(c.ResponseTypes),
		Scope:                   c.Scope,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		RegistrationMethod:      c.RegistrationMethod,
		RegistrationStatus:      c.RegistrationStatus,
		IsTrustedConsole:        c.IsTrustedConsole,
		HasSecret:               c.ClientSecretHash != "",
		CreatedAt:               c.CreatedAt,
		ApprovedAt:              c.ApprovedAt,
		ApprovedBy:              c.ApprovedBy,
		LastUsedAt:              c.LastUsedAt,
	}
}

// validateClientFields normalizes and validates the pre-registered client
// fields shared by create and update.
func validateClientFields(name, clientURI string, redirectURIs, grantTypes, responseTypes []string, scope, authMethod string) (normGrant, normResp []string, normURI string, normName string, authErr *errors.Error) {
	normName = strings.TrimSpace(name)
	if normName == "" || len(normName) > 200 {
		return nil, nil, "", "", oauthErr("SV_REQ102", "client_name is required and must be at most 200 characters")
	}
	normURI = strings.TrimSpace(clientURI)
	if normURI != "" {
		u, uerr := url.Parse(normURI)
		if uerr != nil || u.Scheme != "https" || u.Host == "" || urlParseHasUserOrQuery(u) {
			return nil, nil, "", "", oauthErr("SV_REQ102", "client_uri must be an https URL without userinfo or query")
		}
		if len(normURI) > 2048 {
			return nil, nil, "", "", oauthErr("SV_REQ102", "client_uri is too long")
		}
	}
	if len(redirectURIs) == 0 || len(redirectURIs) > 20 {
		return nil, nil, "", "", oauthErr("SV_REQ102", "redirect_uris must list between 1 and 20 URIs")
	}
	for _, uri := range redirectURIs {
		if !validateRedirectURI(uri) {
			return nil, nil, "", "", oauthErr("SV_REQ102", "redirect_uris contains an invalid URI")
		}
	}
	if len(grantTypes) == 0 {
		normGrant = []string{"authorization_code", "refresh_token"}
	} else {
		seen := map[string]bool{}
		for _, g := range grantTypes {
			if g != "authorization_code" && g != "refresh_token" {
				return nil, nil, "", "", oauthErr("SV_REQ102", "grant_types may only contain authorization_code and refresh_token")
			}
			if !seen[g] {
				seen[g] = true
				normGrant = append(normGrant, g)
			}
		}
	}
	if len(responseTypes) == 0 {
		normResp = []string{"code"}
	} else {
		for _, r := range responseTypes {
			if r != "code" {
				return nil, nil, "", "", oauthErr("SV_REQ102", "response_types may only contain code")
			}
			normResp = append(normResp, r)
		}
	}
	if !validScopeString(scope) {
		return nil, nil, "", "", oauthErr("SV_REQ102", "scope is malformed")
	}
	switch authMethod {
	case "none", "client_secret_basic", "client_secret_post":
	default:
		return nil, nil, "", "", oauthErr("SV_REQ102", "token_endpoint_auth_method must be none, client_secret_basic or client_secret_post")
	}
	return normGrant, normResp, normURI, normName, nil
}

func urlParseHasUserOrQuery(u *url.URL) bool {
	return u.User != nil || u.RawQuery != "" || u.Fragment != ""
}

// ListClients returns every registered OAuth client.
func (s *Service) ListClients(ctx context.Context) ([]ClientView, *errors.Error) {
	rows, err := s.st.ListOAuthClients(ctx)
	if err != nil {
		return nil, internalErr("oauth client list failed")
	}
	out := make([]ClientView, 0, len(rows))
	for _, c := range rows {
		out = append(out, clientView(c))
	}
	return out, nil
}

// GetClient returns one OAuth client or 404 CO_RES301.
func (s *Service) GetClient(ctx context.Context, clientID string) (*ClientView, *errors.Error) {
	c, err := s.st.GetOAuthClient(ctx, clientID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("CO_RES301", "oauth client does not exist")
		}
		return nil, internalErr("oauth client lookup failed")
	}
	v := clientView(c)
	return &v, nil
}

// CreateClient pre-registers a client (registration_method pre_registered,
// status approved). A client_secret is generated for confidential clients and
// returned exactly once in this response.
func (s *Service) CreateClient(ctx context.Context, in ClientCreateInput, createdBy string) (*ClientView, *errors.Error) {
	authMethod := strings.TrimSpace(in.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}
	grants, responses, uri, name, verr := validateClientFields(in.ClientName, in.ClientURI, in.RedirectURIs, in.GrantTypes, in.ResponseTypes, in.Scope, authMethod)
	if verr != nil {
		return nil, verr
	}
	clientID, err := s.ids.New(platform.PrefixOAuthClient)
	if err != nil {
		return nil, internalErr("client id generation failed")
	}
	now := s.nowUnix()
	var secret, secretHash string
	if authMethod != "none" {
		secret, err = platform.NewOpaqueToken()
		if err != nil {
			return nil, internalErr("client secret generation failed")
		}
		secretHash = sha256Hex(secret)
	}
	c := store.OAuthClient{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		ClientName:              name,
		ClientURI:               uri,
		RedirectURIs:            append([]string(nil), in.RedirectURIs...),
		RedirectHosts:           redirectHostsFromURIs(in.RedirectURIs),
		GrantTypes:              grants,
		ResponseTypes:           responses,
		Scope:                   in.Scope,
		TokenEndpointAuthMethod: authMethod,
		RegistrationMethod:      store.OAuthMethodPreRegistered,
		RegistrationStatus:      store.OAuthStatusApproved,
		IsTrustedConsole:        in.IsTrustedConsole,
		CreatedAt:               now,
		ApprovedAt:              now,
		ApprovedBy:              createdBy,
	}
	if cerr := s.st.CreateOAuthClient(ctx, c); cerr != nil {
		if store.IsKind(cerr, store.KindConstraint) {
			return nil, oauthErr("SV_REQ102", "oauth client could not be stored (constraint)")
		}
		return nil, internalErr("oauth client could not be stored")
	}
	v := clientView(c)
	v.ClientSecret = secret
	return &v, nil
}

// UpdateClient updates a pre-registered client and optionally rotates its
// secret (rotate_secret=true). Unknown clients are 404 CO_RES301 and
// non-pre_registered clients are 400 SV_REQ102.
func (s *Service) UpdateClient(ctx context.Context, clientID string, in ClientUpdateInput) (*ClientView, *errors.Error) {
	c, err := s.st.GetOAuthClient(ctx, clientID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, oauthErr("CO_RES301", "oauth client does not exist")
		}
		return nil, internalErr("oauth client lookup failed")
	}
	if c.RegistrationMethod != store.OAuthMethodPreRegistered {
		return nil, oauthErr("SV_REQ102", "only pre-registered clients can be updated")
	}
	if in.ClientName != nil {
		c.ClientName = *in.ClientName
	}
	if in.ClientURI != nil {
		c.ClientURI = *in.ClientURI
	}
	if in.RedirectURIs != nil {
		c.RedirectURIs = append([]string(nil), (*in.RedirectURIs)...)
	}
	if in.GrantTypes != nil {
		c.GrantTypes = append([]string(nil), (*in.GrantTypes)...)
	}
	if in.ResponseTypes != nil {
		c.ResponseTypes = append([]string(nil), (*in.ResponseTypes)...)
	}
	if in.Scope != nil {
		c.Scope = *in.Scope
	}
	if in.TokenEndpointAuthMethod != nil {
		c.TokenEndpointAuthMethod = *in.TokenEndpointAuthMethod
	}
	if in.IsTrustedConsole != nil {
		c.IsTrustedConsole = *in.IsTrustedConsole
	}
	if in.RotateSecret && c.TokenEndpointAuthMethod == "none" {
		return nil, oauthErr("SV_REQ102", "a public client (token_endpoint_auth_method=none) has no secret to rotate")
	}
	if in.TokenEndpointAuthMethod != nil && c.TokenEndpointAuthMethod == "none" && c.ClientSecretHash != "" {
		c.ClientSecretHash = ""
	}
	grants, responses, uri, name, verr := validateClientFields(c.ClientName, c.ClientURI, c.RedirectURIs, c.GrantTypes, c.ResponseTypes, c.Scope, c.TokenEndpointAuthMethod)
	if verr != nil {
		return nil, verr
	}
	c.ClientName = name
	c.ClientURI = uri
	c.GrantTypes = grants
	c.ResponseTypes = responses
	c.RedirectHosts = redirectHostsFromURIs(c.RedirectURIs)

	var newSecret string
	if in.RotateSecret {
		sec, terr := platform.NewOpaqueToken()
		if terr != nil {
			return nil, internalErr("client secret generation failed")
		}
		newSecret = sec
		c.ClientSecretHash = sha256Hex(sec)
	} else if c.TokenEndpointAuthMethod != "none" && c.ClientSecretHash == "" {
		sec, terr := platform.NewOpaqueToken()
		if terr != nil {
			return nil, internalErr("client secret generation failed")
		}
		newSecret = sec
		c.ClientSecretHash = sha256Hex(sec)
	}
	ok, uerr := s.st.UpdateOAuthClientAdmin(ctx, c)
	if uerr != nil {
		return nil, internalErr("oauth client update failed")
	}
	if !ok {
		return nil, oauthErr("CO_RES301", "oauth client does not exist")
	}
	v := clientView(c)
	v.ClientSecret = newSecret
	return &v, nil
}

// DeleteClient removes an OAuth client registration. Unknown clients are 404
// CO_RES301.
func (s *Service) DeleteClient(ctx context.Context, clientID string) *errors.Error {
	ok, err := s.st.DeleteOAuthClient(ctx, clientID)
	if err != nil {
		return internalErr("oauth client deletion failed")
	}
	if !ok {
		return oauthErr("CO_RES301", "oauth client does not exist")
	}
	return nil
}
