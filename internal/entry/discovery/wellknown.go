package discovery

import (
	"encoding/json"
	"net/http"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/snp"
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
)

// SNP v0.2.0 §3 discovery constants (protocol.json v0.2.0 top-level values and
// default_limits). They are the fallback values when no NodeDiscoverySnapshot
// is supplied and the defaults a Server advertises when a setting equals the
// protocol default.
const (
	// NodeWireProtocolVersion is the SNP wire version (<major>.<minor>) offered.
	NodeWireProtocolVersion = "0.2"
	// PairingApproval and PairingClosed are the only valid pairing values.
	PairingApproval = "approval"
	PairingClosed   = "closed"
	// DefaultJSONMaxBytes is default_limits.json_max_bytes (1 MiB).
	DefaultJSONMaxBytes int64 = 1048576
	// DefaultContentMaxBytes is default_limits.content_max_bytes (1 GiB).
	DefaultContentMaxBytes int64 = 1073741824
	// DefaultChunkMaxBytes is default_limits.chunk_max_bytes (8 MiB).
	DefaultChunkMaxBytes int64 = 8388608
	// DefaultFrameMaxBytes is default_limits.frame_max_bytes (8 MiB).
	DefaultFrameMaxBytes int64 = 8388608
	// DefaultPreSignatureBodyMaxBytes is default_limits.pre_signature_body_max_bytes
	// (the 4 KiB max POST /pair body before signature).
	DefaultPreSignatureBodyMaxBytes int64 = 4096
	// DefaultPendingPairingMax is default_limits.pending_pairing_max.
	DefaultPendingPairingMax = 128
	// DefaultHeartbeatSec is default_limits.heartbeat_sec.
	DefaultHeartbeatSec = 15
	// DefaultPollWaitSec is default_limits.poll_wait_sec.
	DefaultPollWaitSec = 30
	// DefaultOfflineStopSec is default_limits.offline_stop_sec.
	DefaultOfflineStopSec = 45
	// DefaultLiveRateLimitPerSec is default_limits.live_rate_limit_per_sec.
	DefaultLiveRateLimitPerSec = 10
)

// defaultNodeTransports, defaultNodeSigAlgs and defaultNodeE2EESuites are the
// protocol.json v0.2.0 top-level transports / sig_algs / e2ee_suites values.
var (
	defaultNodeTransports = []string{"http/1.1", "h2", "h3"}
	defaultNodeSigAlgs    = []string{snp.SignatureAlgP256SHA256}
	defaultNodeE2EESuites = []string{snp.E2EESuite}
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

// NodeDiscoveryLimits is the discovery limits object (protocol.json
// $defs/limits): the four required keys (json_max_bytes, content_max_bytes,
// chunk_max_bytes, frame_max_bytes) plus the six remaining default_limits keys
// and the optional storage_max_bytes (present only when the Server enforces a
// total content storage quota).
type NodeDiscoveryLimits struct {
	JSONMaxBytes             int64 `json:"json_max_bytes"`
	ContentMaxBytes          int64 `json:"content_max_bytes"`
	ChunkMaxBytes            int64 `json:"chunk_max_bytes"`
	FrameMaxBytes            int64 `json:"frame_max_bytes"`
	PreSignatureBodyMaxBytes int64 `json:"pre_signature_body_max_bytes"`
	PendingPairingMax        int   `json:"pending_pairing_max"`
	HeartbeatSec             int   `json:"heartbeat_sec"`
	PollWaitSec              int   `json:"poll_wait_sec"`
	OfflineStopSec           int   `json:"offline_stop_sec"`
	LiveRateLimitPerSec      int   `json:"live_rate_limit_per_sec"`
	StorageMaxBytes          int64 `json:"storage_max_bytes,omitempty"`
}

// NodeDiscovery is the GET /.well-known/suzume-node document (SNP v0.2.0 §3).
// It follows protocol.json wire_schemas.endpoints.discovery_response one field
// at a time: protocol_versions, base_url, pairing, transports, sig_algs,
// e2ee_suites and limits are required; experimental_features (always {}),
// disabled[] (disabled_entry objects), security_advisories[] and
// signed_bundle are the optional §3 members (signed_bundle is omitted only
// when no verified bundle reference is available; a Node MUST fail closed when
// it is absent). The discovery document is unsigned: every security-relevant
// field MUST be confirmed against the signed bundle referenced by
// signed_bundle.
type NodeDiscovery struct {
	ProtocolVersions     []string            `json:"protocol_versions"`
	BaseURL              string              `json:"base_url"`
	Pairing              string              `json:"pairing"`
	Transports           []string            `json:"transports"`
	SigAlgs              []string            `json:"sig_algs"`
	E2EESuites           []string            `json:"e2ee_suites"`
	ExperimentalFeatures map[string]bool     `json:"experimental_features"`
	Disabled             []snp.DisabledEntry `json:"disabled"`
	SecurityAdvisories   []json.RawMessage   `json:"security_advisories"`
	SignedBundle         *snp.SignedBundle   `json:"signed_bundle,omitempty"`
	Limits               NodeDiscoveryLimits `json:"limits"`
}

func (d *discovery) handleSuzumeNode(w http.ResponseWriter, r *http.Request) {
	httpapi.WriteJSON(w, http.StatusOK, d.suzumeNodeDiscovery(r))
}

// suzumeNodeDiscovery builds the SNP v0.2.0 §3 discovery_response from the
// NodeDiscoveryHooks.Snapshot state. Zero snapshot values fall back to the
// protocol.json v0.2.0 defaults so the required fields are always present and
// schema-valid.
func (d *discovery) suzumeNodeDiscovery(r *http.Request) NodeDiscovery {
	var snap NodeDiscoverySnapshot
	if d.node.Snapshot != nil {
		snap = d.node.Snapshot()
	}
	pairing := snap.Pairing
	if pairing != PairingClosed {
		pairing = PairingApproval
	}
	features := snap.ExperimentalFeatures
	if features == nil {
		features = map[string]bool{}
	}
	disabled := snap.Disabled
	if disabled == nil {
		disabled = []snp.DisabledEntry{}
	}
	advisories := snap.SecurityAdvisories
	if advisories == nil {
		advisories = []json.RawMessage{}
	}
	return NodeDiscovery{
		ProtocolVersions:     nonEmptyStrings(snap.ProtocolVersions, []string{NodeWireProtocolVersion}),
		BaseURL:              d.baseURL(r) + "/node/v0",
		Pairing:              pairing,
		Transports:           nonEmptyStrings(snap.Transports, defaultNodeTransports),
		SigAlgs:              nonEmptyStrings(snap.SigAlgs, defaultNodeSigAlgs),
		E2EESuites:           nonEmptyStrings(snap.E2EESuites, defaultNodeE2EESuites),
		ExperimentalFeatures: features,
		Disabled:             disabled,
		SecurityAdvisories:   advisories,
		SignedBundle:         snap.SignedBundle,
		Limits:               discoveryLimitsWithDefaults(snap.Limits),
	}
}

// nonEmptyStrings returns a copy of in without empty elements, or a copy of
// fallback when none remain.
func nonEmptyStrings(in, fallback []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), fallback...)
	}
	return out
}

// discoveryLimitsWithDefaults fills every zero or out-of-range limit with its
// protocol.json default (the four required keys keep their schema minimums).
func discoveryLimitsWithDefaults(in NodeDiscoveryLimits) NodeDiscoveryLimits {
	out := in
	if out.JSONMaxBytes < 1024 {
		out.JSONMaxBytes = DefaultJSONMaxBytes
	}
	if out.ContentMaxBytes < 1 {
		out.ContentMaxBytes = DefaultContentMaxBytes
	}
	if out.ChunkMaxBytes < 1 {
		out.ChunkMaxBytes = DefaultChunkMaxBytes
	}
	if out.FrameMaxBytes < 1 {
		out.FrameMaxBytes = DefaultFrameMaxBytes
	}
	if out.PreSignatureBodyMaxBytes < 1 {
		out.PreSignatureBodyMaxBytes = DefaultPreSignatureBodyMaxBytes
	}
	if out.PendingPairingMax < 1 {
		out.PendingPairingMax = DefaultPendingPairingMax
	}
	if out.HeartbeatSec < 1 {
		out.HeartbeatSec = DefaultHeartbeatSec
	}
	if out.PollWaitSec < 1 {
		out.PollWaitSec = DefaultPollWaitSec
	}
	if out.OfflineStopSec < 1 {
		out.OfflineStopSec = DefaultOfflineStopSec
	}
	if out.LiveRateLimitPerSec < 1 {
		out.LiveRateLimitPerSec = DefaultLiveRateLimitPerSec
	}
	if out.StorageMaxBytes < 1 {
		out.StorageMaxBytes = 0
	}
	return out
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
