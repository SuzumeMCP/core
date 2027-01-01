package discovery

import (
	"embed"
	"encoding/json"
	"fmt"
	"time"
)

// manifestFS embeds the four Profile manifests and the well-known index
// template. The files are byte-for-byte copies of
// docs/structured/profiles/{mcp,console,api,board,index}.json (the structured
// form of docs/suzumemcp-profile-schema-draft.json); golden tests in this
// package verify the served bytes still match the docs copies.
//
//go:embed manifests
var manifestFS embed.FS

// profileOrder is the canonical Profile order (mcp, console, api, board).
var profileOrder = []string{"mcp", "console", "api", "board"}

// ProfileIDs returns the four Profile ids in canonical order.
func ProfileIDs() []string { return append([]string(nil), profileOrder...) }

// IsProfileID reports whether id is one of mcp, console, api, board.
func IsProfileID(id string) bool {
	for _, p := range profileOrder {
		if p == id {
			return true
		}
	}
	return false
}

// ManifestJSON returns a copy of the embedded profile.json document of id
// (for example "profiles/mcp/profile.json"). The served bytes are the embedded
// golden file verbatim.
func ManifestJSON(id string) ([]byte, bool) {
	if !IsProfileID(id) {
		return nil, false
	}
	data, err := manifestFS.ReadFile("manifests/" + id + ".json")
	if err != nil {
		return nil, false
	}
	return append([]byte(nil), data...), true
}

// ProfileFeature is one entry of the features[] array of a Profile manifest.
type ProfileFeature struct {
	ID           string   `json:"id"`
	ConfigKey    string   `json:"config_key"`
	Default      any      `json:"default"`
	Values       []string `json:"values,omitempty"`
	Min          *int64   `json:"min,omitempty"`
	Max          *int64   `json:"max,omitempty"`
	Experimental bool     `json:"experimental"`
}

// ErrorsRef is the errors{} object of a Profile manifest.
type ErrorsRef struct {
	Prefix     string `json:"prefix"`
	CodeFormat string `json:"code_format"`
	Count      int    `json:"count"`
	URL        string `json:"url"`
}

// ProfileManifest is the runtime view of one embedded profile.json. The full
// document is served from the embedded file; this struct only carries the
// fields the server needs at runtime (identity, lifecycle, errors count and
// the feature table).
type ProfileManifest struct {
	ID           string           `json:"id"`
	Version      string           `json:"version"`
	Status       string           `json:"status"`
	Mandatory    bool             `json:"mandatory"`
	DeprecatedAt *time.Time       `json:"deprecated_at"`
	SunsetAt     *time.Time       `json:"sunset_at"`
	ReplacedBy   *string          `json:"replaced_by"`
	Endpoint     string           `json:"endpoint"`
	ManifestURL  string           `json:"manifest_url"`
	Errors       ErrorsRef        `json:"errors"`
	SupportedSNP json.RawMessage  `json:"supported_snp"`
	Features     []ProfileFeature `json:"features"`
}

var manifestCache = func() map[string]ProfileManifest {
	out := make(map[string]ProfileManifest, len(profileOrder))
	for _, id := range profileOrder {
		raw, err := manifestFS.ReadFile("manifests/" + id + ".json")
		if err != nil {
			panic(fmt.Sprintf("discovery: embedded manifest %s missing: %v", id, err))
		}
		var m ProfileManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			panic(fmt.Sprintf("discovery: embedded manifest %s invalid: %v", id, err))
		}
		if m.ID != id {
			panic(fmt.Sprintf("discovery: embedded manifest %s has id %q", id, m.ID))
		}
		out[id] = m
	}
	return out
}()

// Manifest returns the parsed embedded manifest of id.
func Manifest(id string) (ProfileManifest, bool) {
	m, ok := manifestCache[id]
	return m, ok
}

// WellKnownServer is the server{} object of GET /.well-known/suzume-mcp. The
// lifecycle, token_format and errors objects are published verbatim from the
// embedded index template.
type WellKnownServer struct {
	Name         string                `json:"name"`
	Version      string                `json:"version"`
	Experimental WellKnownExperimental `json:"experimental"`
	Lifecycle    json.RawMessage       `json:"lifecycle"`
	TokenFormat  json.RawMessage       `json:"token_format"`
	Errors       json.RawMessage       `json:"errors"`
}

// WellKnownExperimental is server.experimental of the well-known index: the
// documented master switch description (experimental.enabled).
type WellKnownExperimental struct {
	Enabled         bool            `json:"enabled"`
	MasterConfigKey string          `json:"master_config_key"`
	WhenMasterOff   json.RawMessage `json:"when_master_off"`
}

// WellKnownProfile is one element of profiles[] in the well-known index. The
// index is an index only: each entry carries the Profile id, its endpoint and
// the canonical manifest_url / errors_url; the manifest body lives at
// /profiles/{id}/profile.json.
type WellKnownProfile struct {
	ID          string `json:"id"`
	Endpoint    string `json:"endpoint"`
	ManifestURL string `json:"manifest_url"`
	ErrorsURL   string `json:"errors_url"`
	Enabled     bool   `json:"enabled"`
}

// WellKnownIndex is the GET /.well-known/suzume-mcp document
// (schema suzumemcp.well-known/0.1, index_only: true).
type WellKnownIndex struct {
	Schema    string             `json:"schema"`
	IndexOnly bool               `json:"index_only"`
	Canonical string             `json:"canonical"`
	Server    WellKnownServer    `json:"server"`
	Profiles  []WellKnownProfile `json:"profiles"`
}

// wellKnownIndexTemplate parses the embedded index template once and returns a
// deep copy per call so handlers can override the runtime fields (version,
// experimental.enabled, profiles[].enabled) without shared state.
var wellKnownTemplate = func() WellKnownIndex {
	raw, err := manifestFS.ReadFile("manifests/index.json")
	if err != nil {
		panic(fmt.Sprintf("discovery: embedded index template missing: %v", err))
	}
	var idx WellKnownIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		panic(fmt.Sprintf("discovery: embedded index template invalid: %v", err))
	}
	if idx.Schema != WellKnownSchema {
		panic(fmt.Sprintf("discovery: embedded index template schema %q != %q", idx.Schema, WellKnownSchema))
	}
	return idx
}()

// WellKnownSchema is the schema identifier of /.well-known/suzume-mcp.
const WellKnownSchema = "suzumemcp.well-known/0.1"

func wellKnownIndexTemplate() WellKnownIndex {
	idx := wellKnownTemplate
	idx.Profiles = append([]WellKnownProfile(nil), wellKnownTemplate.Profiles...)
	return idx
}
