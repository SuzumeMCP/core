package discovery

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// Protocol constants shared with the Profile manifests, /api/v0/meta and
// /.well-known/suzume-node (docs/suzumemcp-profile-schema-draft.json,
// docs/suzumemcp-spec-v0.1.md).
const (
	// ServerName is the product name in every server{} object.
	ServerName = "SuzumeMCP"
	// SNPCurrentContract is the SNP contract version this server implements.
	SNPCurrentContract = "0.2.0"
	// SNPSupportedRange is the accepted SNP contract range.
	SNPSupportedRange = ">=0.2.0 <1.0.0"
	// DPoPAlg is the only DPoP JWS algorithm accepted (RFC 9449, ES256).
	DPoPAlg = "ES256"
	// PKCEMethod is the only accepted PKCE code challenge method (S256).
	PKCEMethod = "S256"
	// NodeDiscoverySchema identifies the /.well-known/suzume-node document.
	NodeDiscoverySchema = "suzumemcp.node-discovery/0.1"
)

// handleWellKnown serves GET /.well-known/suzume-mcp: an index only.
//
// The embedded index template (docs/structured/profiles/index.json = the
// well_known object of docs/suzumemcp-profile-schema-draft.json) supplies the
// schema, server description (experimental / lifecycle / token_format /
// errors) and the four Profile entries with their canonical manifest_url and
// errors_url. Only the runtime values are overridden here:
//
//   - server.version          = build version
//   - server.experimental.enabled = config.FeatureView().MasterEnabled()
//   - profiles[].enabled      = httpapi.Gate.ProfileEnabled (two-stage gate)
//
// The index never inlines a Profile manifest or error catalogue.
func (d *discovery) handleWellKnown(w http.ResponseWriter, r *http.Request) {
	idx := wellKnownIndexTemplate()
	idx.Server.Version = d.build.Version
	idx.Server.Experimental.Enabled = d.view.MasterEnabled()
	for i := range idx.Profiles {
		idx.Profiles[i].Enabled = d.gate.ProfileEnabled(httpapi.ProfileID(idx.Profiles[i].ID))
	}
	httpapi.WriteJSON(w, http.StatusOK, idx)
}

// NodeDiscovery is the GET /.well-known/suzume-node document. PR-05 publishes
// the static part: protocol identity, endpoint and supported contract range.
// signed_bundle and disabled[] are filled by the NodeDiscoveryHooks once the
// signed SNP contract bundle verification lands in M3 (PR-10); until then they
// are null and [] respectively. Security-relevant facts always live in the
// Ed25519-signed bundle, never in these unsigned fields alone.
type NodeDiscovery struct {
	Schema          string   `json:"schema"`
	Protocol        string   `json:"protocol"`
	Endpoint        string   `json:"endpoint"`
	CurrentContract string   `json:"current_contract"`
	SupportedRange  string   `json:"supported_range"`
	SignedBundle    any      `json:"signed_bundle"`
	Disabled        []string `json:"disabled"`
}

func (d *discovery) handleSuzumeNode(w http.ResponseWriter, r *http.Request) {
	doc := NodeDiscovery{
		Schema:          NodeDiscoverySchema,
		Protocol:        "snp",
		Endpoint:        d.baseURL(r) + "/node/v0",
		CurrentContract: SNPCurrentContract,
		SupportedRange:  SNPSupportedRange,
		SignedBundle:    nil,
		Disabled:        []string{},
	}
	if d.node.SignedBundle != nil {
		doc.SignedBundle = d.node.SignedBundle()
	}
	if d.node.Disabled != nil {
		if v := d.node.Disabled(); v != nil {
			doc.Disabled = v
		}
	}
	httpapi.WriteJSON(w, http.StatusOK, doc)
}

// ProtectedResourceMetadata is the RFC 9728 OAuth 2.0 Protected Resource
// Metadata document served at /.well-known/oauth-protected-resource and its
// per-Profile variants /mcp, /api and /board (audience separation: each
// profile has its own resource identifier, and console has no document
// because OAuth access tokens are never issued for aud=console).
type ProtectedResourceMetadata struct {
	Resource                      string   `json:"resource"`
	AuthorizationServers          []string `json:"authorization_servers"`
	BearerMethodsSupported        []string `json:"bearer_methods_supported"`
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported"`
	ResourceName                  string   `json:"resource_name"`
}

// handleProtectedResource returns the handler for one RFC 9728 document.
// suffix is appended to the public base URL for the resource identifier
// ("" for the common document, "/mcp", "/api/v0", "/board/v0").
func (d *discovery) handleProtectedResource(suffix, name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := d.baseURL(r)
		doc := ProtectedResourceMetadata{
			Resource:                      base + suffix,
			AuthorizationServers:          []string{base},
			BearerMethodsSupported:        []string{"header"},
			DPoPSigningAlgValuesSupported: []string{DPoPAlg},
			ResourceName:                  name,
		}
		httpapi.WriteJSON(w, http.StatusOK, doc)
	}
}

// AuthorizationServerMetadata is the RFC 8414 OAuth 2.0 Authorization Server
// Metadata document served at /.well-known/oauth-authorization-server.
//
//   - client_id_metadata_document_supported is always true (CIMD is the
//     recommended registration method, MCP 2026-07-28).
//   - code_challenge_methods_supported is only S256 (plain is rejected).
//   - dpop_signing_alg_values_supported is only ES256.
//   - registration_endpoint (DCR, deprecated compatibility only) is published
//     only when oauth.dcr_mode is not "disabled" (the default is disabled);
//     suzumemcp_registration_policy always states the mode and the deprecation.
//   - There is no jwks_uri: all tokens are opaque and no JWKS exists.
type AuthorizationServerMetadata struct {
	Issuer                                     string             `json:"issuer"`
	AuthorizationEndpoint                      string             `json:"authorization_endpoint"`
	TokenEndpoint                              string             `json:"token_endpoint"`
	RevocationEndpoint                         string             `json:"revocation_endpoint"`
	RegistrationEndpoint                       string             `json:"registration_endpoint,omitempty"`
	ResponseTypesSupported                     []string           `json:"response_types_supported"`
	GrantTypesSupported                        []string           `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string           `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported          []string           `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported     []string           `json:"revocation_endpoint_auth_methods_supported"`
	DPoPSigningAlgValuesSupported              []string           `json:"dpop_signing_alg_values_supported"`
	ClientIDMetadataDocumentSupported          bool               `json:"client_id_metadata_document_supported"`
	AuthorizationResponseIssParameterSupported bool               `json:"authorization_response_iss_parameter_supported"`
	SuzumemcpRegistrationPolicy                RegistrationPolicy `json:"suzumemcp_registration_policy"`
}

// RegistrationPolicy states the client registration stance (MCP 2026-07-28:
// CIMD recommended, DCR deprecated compatibility only, DCR default disabled).
type RegistrationPolicy struct {
	Recommended string    `json:"recommended"`
	CIMDEnabled bool      `json:"cimd_enabled"`
	DCR         DCRPolicy `json:"dcr"`
}

// DCRPolicy describes the Dynamic Client Registration compatibility mode.
type DCRPolicy struct {
	Mode       string `json:"mode"`
	Default    string `json:"default"`
	Deprecated bool   `json:"deprecated"`
}

func (d *discovery) handleAuthorizationServer(w http.ResponseWriter, r *http.Request) {
	base := d.baseURL(r)
	doc := AuthorizationServerMetadata{
		Issuer:                        base,
		AuthorizationEndpoint:         base + "/authorize",
		TokenEndpoint:                 base + "/token",
		RevocationEndpoint:            base + "/revoke",
		ResponseTypesSupported:        []string{"code"},
		GrantTypesSupported:           []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported: []string{PKCEMethod},
		TokenEndpointAuthMethodsSupported: []string{
			"none", "client_secret_basic", "client_secret_post",
		},
		RevocationEndpointAuthMethodsSupported: []string{
			"none", "client_secret_basic", "client_secret_post",
		},
		DPoPSigningAlgValuesSupported:              []string{DPoPAlg},
		ClientIDMetadataDocumentSupported:          true,
		AuthorizationResponseIssParameterSupported: true,
		SuzumemcpRegistrationPolicy: RegistrationPolicy{
			Recommended: "cimd",
			CIMDEnabled: d.cfg.OAuth.CIMDEnabled,
			DCR: DCRPolicy{
				Mode:       d.cfg.OAuth.DCRMode,
				Default:    config.DCRDisabled,
				Deprecated: true,
			},
		},
	}
	if d.cfg.OAuth.DCRMode != config.DCRDisabled {
		doc.RegistrationEndpoint = base + "/register"
	}
	httpapi.WriteJSON(w, http.StatusOK, doc)
}
