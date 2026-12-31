package discovery

import (
	"net/http"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// Values fixed by docs/suzumemcp-compatibility.md §4 and
// docs/structured/meta.example.json for GET /api/v0/meta.
const (
	// APIVersion is the /api/v0 contract date ("YYYY-MM-DD"); it changes only
	// when the /api/v0 contract changes in a breaking way.
	APIVersion = "2026-12-31"
	// MCPProtocolModern is the current MCP protocol version.
	MCPProtocolModern = "2026-07-28"
	// BoardSchema and BoardSchemaVersion identify the Board schema.
	BoardSchema        = "suzumemcp.board/1"
	BoardSchemaVersion = "2026-12-31"
	// EventsLongPollMaxSec is the fixed long-poll bound published in limits and
	// features (docs/structured/limits-and-ttls.json).
	EventsLongPollMaxSec int64 = 30
	// MaxBodyBytes is the general (post-auth) JSON body limit (1 MiB).
	MaxBodyBytes int64 = 1048576
	// LiveFPSMax and LiveFPSDefault are the SNP v0.2.0 live stream FPS bounds.
	LiveFPSMax     = 10
	LiveFPSDefault = 5
	// E2EEPolicyDefault is the default SNP E2EE policy.
	E2EEPolicyDefault = "prefer"
	// ConsoleAudiencePolicy is the OAuth console audience policy.
	ConsoleAudiencePolicy = "pre_registered_only"
)

// MetaServer is the server{} object of GET /api/v0/meta.
type MetaServer struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// MetaProfile is one entry of profiles{} in GET /api/v0/meta.
type MetaProfile struct {
	Version   string `json:"version"`
	Status    string `json:"status"`
	Mandatory bool   `json:"mandatory"`
	Endpoint  string `json:"endpoint"`
}

// MetaProfiles lists the four Profiles in canonical order (mcp, console, api,
// board).
type MetaProfiles struct {
	MCP     MetaProfile `json:"mcp"`
	Console MetaProfile `json:"console"`
	API     MetaProfile `json:"api"`
	Board   MetaProfile `json:"board"`
}

// MetaLimits is the limits{} object of GET /api/v0/meta.
type MetaLimits struct {
	PreSignatureBodyMaxBytes int64 `json:"pre_signature_body_max_bytes"`
	MaxBodyBytes             int64 `json:"max_body_bytes"`
	ChunkMaxBytes            int64 `json:"chunk_max_bytes"`
	ContentMaxBytes          int64 `json:"content_max_bytes"`
	EventsLongPollMaxSec     int64 `json:"events_long_poll_max_sec"`
	StorageMaxBytes          int64 `json:"storage_max_bytes"`
}

// Meta is the GET /api/v0/meta document of
// docs/suzumemcp-compatibility.md §4 (confirmed JSON).
type Meta struct {
	Server     MetaServer     `json:"server"`
	APIVersion string         `json:"api_version"`
	Profiles   MetaProfiles   `json:"profiles"`
	Features   map[string]any `json:"features"`
	Limits     MetaLimits     `json:"limits"`
	Time       string         `json:"time"`
}

// BuildMeta assembles GET /api/v0/meta. features carries the effective runtime
// values from cfg: config keys that change the effective feature value
// (oauth.dcr_mode, oauth.cimd_enabled, console.reauth_ttl_sec,
// oauth.access_token_ttl_sec, mcp.static_bearer_enabled, mcp.ai_tools_enabled,
// api.uploads_enabled, files.share_enabled, files.webdav_enabled, the limits)
// and the experimental two-stage gate (experimental.enabled and
// experimental.features = [] while the master switch is off).
//
// A nil cfg means config.Default(); a nil lifecycle means the manifest
// defaults (all recommended).
func BuildMeta(cfg *config.Config, build BuildInfo, now time.Time, lifecycle *httpapi.LifecycleRegistry) Meta {
	if cfg == nil {
		cfg = config.Default()
	}
	if lifecycle == nil {
		lifecycle = DefaultLifecycle()
	}
	build = build.normalized()
	view := cfg.FeatureView()

	profileOf := func(id string) MetaProfile {
		m := manifestCache[id]
		status := m.Status
		if st := lifecycle.Get(httpapi.ProfileID(id)); st.Status != "" {
			status = st.Status
		}
		return MetaProfile{
			Version:   m.Version,
			Status:    status,
			Mandatory: m.Mandatory,
			Endpoint:  m.Endpoint,
		}
	}

	features := map[string]any{
		"oauth.pkce_s256":              true,
		"oauth.opaque_tokens":          true,
		"oauth.dcr":                    cfg.OAuth.DCRMode,
		"oauth.cimd":                   cfg.OAuth.CIMDEnabled,
		"oauth.console_audience":       ConsoleAudiencePolicy,
		"oauth.access_token_ttl_sec":   cfg.OAuth.AccessTokenTTLSec,
		"console.webauthn":             true,
		"console.totp":                 true,
		"console.device_key_dpop":      true,
		"console.device_key_rfc9421":   true,
		"console.sse":                  true,
		"console.reauth_ttl_sec":       cfg.Console.ReauthTTLSec,
		"mcp.protocol_modern":          MCPProtocolModern,
		"mcp.protocol_legacy":          []string{"2025-11-25", "2025-06-18", "2025-03-26"},
		"mcp.static_bearer":            cfg.MCP.StaticBearerEnabled,
		"mcp.ai_tools":                 cfg.MCP.AIToolsEnabled,
		"api.events_long_poll":         true,
		"api.events_long_poll_max_sec": EventsLongPollMaxSec,
		"api.uploads":                  cfg.API.UploadsEnabled,
		"board.enabled":                true,
		"board.schema":                 BoardSchema,
		"board.schema_version":         BoardSchemaVersion,
		"board.schema_changed_event":   true,
		"files.share":                  cfg.Files.ShareEnabled,
		"files.webdav":                 cfg.Files.WebDAVEnabled,
		"files.path_modes":             []string{"posix", "native"},
		"files.cas_versions":           true,
		"node.snp":                     SNPCurrentContract,
		"node.snp_range":               SNPSupportedRange,
		"node.live_fps_max":            LiveFPSMax,
		"node.live_fps_default":        LiveFPSDefault,
		"node.e2ee_policy":             E2EEPolicyDefault,
		"experimental.enabled":         view.MasterEnabled(),
		"experimental.features":        view.EffectiveFeatures(),
	}

	return Meta{
		Server: MetaServer{
			Name:      ServerName,
			Version:   build.Version,
			Commit:    build.Commit,
			BuildTime: build.BuildTime,
		},
		APIVersion: APIVersion,
		Profiles: MetaProfiles{
			MCP:     profileOf("mcp"),
			Console: profileOf("console"),
			API:     profileOf("api"),
			Board:   profileOf("board"),
		},
		Features: features,
		Limits: MetaLimits{
			PreSignatureBodyMaxBytes: cfg.PreSignatureBodyMaxBytes,
			MaxBodyBytes:             MaxBodyBytes,
			ChunkMaxBytes:            cfg.Limits.ChunkMaxBytes,
			ContentMaxBytes:          cfg.Limits.ContentMaxBytes,
			EventsLongPollMaxSec:     EventsLongPollMaxSec,
			StorageMaxBytes:          cfg.Limits.StorageMaxBytes,
		},
		Time: now.UTC().Format(time.RFC3339),
	}
}

// handleMeta serves GET /api/v0/meta (public, Cache-Control: no-store, no ETag).
func (d *discovery) handleMeta(w http.ResponseWriter, r *http.Request) {
	meta := BuildMeta(d.cfg, d.build, d.clock.Now(), d.lifecycle)
	httpapi.WriteJSON(w, http.StatusOK, meta)
}
