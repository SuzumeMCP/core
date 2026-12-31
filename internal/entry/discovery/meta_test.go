package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

func TestMetaIsPublicAndShapedPerConfirmedJSON(t *testing.T) {
	rt := newTestRouter(t, Options{})
	// No Authorization header, no cookies: plain public GET.
	rec := doGet(rt, "/api/v0/meta")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := decodeJSON(t, rec)
	if got := strings.Join(sortedKeys(body), ","); got != "api_version,features,limits,profiles,server,time" {
		t.Fatalf("top-level keys = %s", got)
	}
	if body["api_version"] != "2026-12-31" {
		t.Errorf("api_version = %v, want 2026-12-31", body["api_version"])
	}
	if body["time"] != "2026-12-31T12:00:00Z" {
		t.Errorf("time = %v, want the clock time in RFC 3339 UTC", body["time"])
	}
	server := body["server"].(map[string]any)
	if got := strings.Join(sortedKeys(server), ","); got != "build_time,commit,name,version" {
		t.Errorf("server keys = %s", got)
	}
	if server["name"] != "SuzumeMCP" {
		t.Errorf("server.name = %v", server["name"])
	}

	features := body["features"].(map[string]any)
	// §4.1 feature keys, all present with the documented types.
	for _, key := range []string{
		"oauth.pkce_s256", "oauth.opaque_tokens", "oauth.dcr", "oauth.cimd",
		"oauth.console_audience", "oauth.access_token_ttl_sec",
		"console.webauthn", "console.totp", "console.device_key_dpop", "console.device_key_rfc9421",
		"console.sse", "console.reauth_ttl_sec",
		"mcp.protocol_modern", "mcp.protocol_legacy", "mcp.static_bearer", "mcp.ai_tools",
		"api.events_long_poll", "api.events_long_poll_max_sec", "api.uploads",
		"board.enabled", "board.schema", "board.schema_version", "board.schema_changed_event",
		"files.share", "files.webdav", "files.path_modes", "files.cas_versions",
		"node.snp", "node.snp_range", "node.live_fps_max", "node.live_fps_default", "node.e2ee_policy",
		"experimental.enabled", "experimental.features",
	} {
		if _, ok := features[key]; !ok {
			t.Errorf("features[%q] missing", key)
		}
	}
	if features["experimental.enabled"] != false {
		t.Errorf("experimental.enabled = %v, want false", features["experimental.enabled"])
	}
	ef, ok := features["experimental.features"].([]any)
	if !ok || len(ef) != 0 {
		t.Errorf("experimental.features = %v, want [] (empty array)", features["experimental.features"])
	}

	limits := body["limits"].(map[string]any)
	for _, key := range []string{
		"pre_signature_body_max_bytes", "max_body_bytes", "chunk_max_bytes",
		"content_max_bytes", "events_long_poll_max_sec", "storage_max_bytes",
	} {
		if _, ok := limits[key]; !ok {
			t.Errorf("limits[%q] missing", key)
		}
	}

	profiles := body["profiles"].(map[string]any)
	for id, endpoint := range map[string]string{"mcp": "/mcp", "console": "/console/v0", "api": "/api/v0", "board": "/board/v0"} {
		p, _ := profiles[id].(map[string]any)
		if p == nil {
			t.Fatalf("profiles.%s missing", id)
		}
		if p["version"] != "0.1.0" || p["status"] != "recommended" || p["mandatory"] != true || p["endpoint"] != endpoint {
			t.Errorf("profiles.%s = %v", id, p)
		}
		if got := strings.Join(sortedKeys(p), ","); got != "endpoint,mandatory,status,version" {
			t.Errorf("profiles.%s keys = %s", id, got)
		}
	}
}

func TestMetaReflectsExperimentalTwoStageGate(t *testing.T) {
	// Master OFF even with toggles stored true: effective list is [].
	off := configWith(t, map[string]string{
		"experimental.enabled":  "false",
		"experimental.features": "alpha=true,zeta=true",
	})
	rtOff := newTestRouter(t, Options{Config: off})
	f := decodeJSON(t, doGet(rtOff, "/api/v0/meta"))["features"].(map[string]any)
	if f["experimental.enabled"] != false {
		t.Errorf("master off: experimental.enabled = %v", f["experimental.enabled"])
	}
	if ef, ok := f["experimental.features"].([]any); !ok || len(ef) != 0 {
		t.Errorf("master off: experimental.features = %v, want []", f["experimental.features"])
	}

	// Master ON: only the toggles stored true become effective, sorted.
	on := configWith(t, map[string]string{
		"experimental.enabled":  "true",
		"experimental.features": "zeta=true,beta=false,alpha=true",
	})
	rtOn := newTestRouter(t, Options{Config: on})
	fOn := decodeJSON(t, doGet(rtOn, "/api/v0/meta"))["features"].(map[string]any)
	if fOn["experimental.enabled"] != true {
		t.Errorf("master on: experimental.enabled = %v", fOn["experimental.enabled"])
	}
	ef := fOn["experimental.features"].([]any)
	if len(ef) != 2 || ef[0] != "alpha" || ef[1] != "zeta" {
		t.Errorf("master on: experimental.features = %v, want [alpha zeta]", ef)
	}
}

func TestMetaFeaturesReflectRuntimeConfig(t *testing.T) {
	cfg := configWith(t, map[string]string{
		"oauth.dcr_mode":               "approval_required",
		"oauth.cimd_enabled":           "false",
		"oauth.access_token_ttl_sec":   "1800",
		"console.reauth_ttl_sec":       "120",
		"mcp.static_bearer_enabled":    "false",
		"mcp.ai_tools_enabled":         "true",
		"api.uploads_enabled":          "false",
		"api.events_long_poll_sec":     "15",
		"files.share_enabled":          "false",
		"files.webdav_enabled":         "false",
		"limits.storage_max_bytes":     "2048",
		"limits.content_max_bytes":     "1024",
		"limits.chunk_max_bytes":       "256",
		"pre_signature_body_max_bytes": "32768",
	})
	rt := newTestRouter(t, Options{Config: cfg})
	body := decodeJSON(t, doGet(rt, "/api/v0/meta"))
	f := body["features"].(map[string]any)
	want := map[string]any{
		"oauth.dcr":                  "approval_required",
		"oauth.cimd":                 false,
		"oauth.access_token_ttl_sec": float64(1800),
		"console.reauth_ttl_sec":     float64(120),
		"mcp.static_bearer":          false,
		"mcp.ai_tools":               true,
		"api.uploads":                false,
		"files.share":                false,
		"files.webdav":               false,
	}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("features[%q] = %v, want %v", k, f[k], v)
		}
	}
	lim := body["limits"].(map[string]any)
	wantLim := map[string]float64{
		"pre_signature_body_max_bytes": 32768,
		"max_body_bytes":               1048576,
		"chunk_max_bytes":              256,
		"content_max_bytes":            1024,
		"events_long_poll_max_sec":     30,
		"storage_max_bytes":            2048,
	}
	for k, v := range wantLim {
		if lim[k] != v {
			t.Errorf("limits[%q] = %v, want %v", k, lim[k], v)
		}
	}
	// api.events_long_poll_max_sec is the fixed published bound (30), not the
	// configurable wait default.
	if f["api.events_long_poll_max_sec"] != float64(30) {
		t.Errorf("api.events_long_poll_max_sec = %v, want 30", f["api.events_long_poll_max_sec"])
	}
}

func TestMetaBuildInfoReflected(t *testing.T) {
	build := BuildInfo{Version: "0.2.3", Commit: "abcdef1", BuildTime: "2027-01-02T03:04:05Z"}
	rt := newTestRouter(t, Options{Build: build})
	server := decodeJSON(t, doGet(rt, "/api/v0/meta"))["server"].(map[string]any)
	if server["version"] != "0.2.3" || server["commit"] != "abcdef1" || server["build_time"] != "2027-01-02T03:04:05Z" {
		t.Errorf("meta.server = %v", server)
	}
	idxServer := decodeJSON(t, doGet(rt, "/.well-known/suzume-mcp"))["server"].(map[string]any)
	if idxServer["version"] != "0.2.3" {
		t.Errorf("well-known server.version = %v, want 0.2.3", idxServer["version"])
	}

	// Empty BuildInfo fields fall back to the documented defaults.
	rtDef := newTestRouter(t, Options{Build: BuildInfo{Version: "9.9.9"}})
	s := decodeJSON(t, doGet(rtDef, "/api/v0/meta"))["server"].(map[string]any)
	if s["version"] != "9.9.9" || s["commit"] != "0000000" || s["build_time"] != "2026-12-31T00:00:00Z" {
		t.Errorf("normalized meta.server = %v", s)
	}
}

func TestMetaProfilesFollowLifecycleStatus(t *testing.T) {
	life := DefaultLifecycle()
	dep := fixedNow.Add(-time.Hour)
	sun := fixedNow.Add(24 * time.Hour)
	life.Set(httpapi.ProfileBoard, httpapi.LifecycleState{
		Status:       httpapi.StatusDeprecated,
		DeprecatedAt: &dep,
		SunsetAt:     &sun,
	})
	rt := newTestRouter(t, Options{Lifecycle: life})
	body := decodeJSON(t, doGet(rt, "/api/v0/meta"))
	board := body["profiles"].(map[string]any)["board"].(map[string]any)
	if board["status"] != "deprecated" {
		t.Errorf("profiles.board.status = %v, want deprecated", board["status"])
	}
	if mcp := body["profiles"].(map[string]any)["mcp"].(map[string]any); mcp["status"] != "recommended" {
		t.Errorf("profiles.mcp.status = %v, want recommended", mcp["status"])
	}
}

func TestDeprecatedProfileSendsLifecycleHeadersOnMeta(t *testing.T) {
	clk := platform.NewFakeClock(fixedNow)
	life := DefaultLifecycle()
	dep := fixedNow.Add(-time.Hour)
	sun := fixedNow.Add(24 * time.Hour)
	life.Set(httpapi.ProfileAPI, httpapi.LifecycleState{
		Status:       httpapi.StatusDeprecated,
		DeprecatedAt: &dep,
		SunsetAt:     &sun,
	})
	rt := newTestRouter(t, Options{Clock: clk, Lifecycle: life})

	// /api/v0/meta is under the api Profile: Deprecation + Sunset headers.
	rec := doGet(rt, "/api/v0/meta")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got, want := rec.Header().Get("Deprecation"), httpapi.DeprecationHeaderValue(dep); got != want {
		t.Errorf("Deprecation = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Sunset"), httpapi.SunsetHeaderValue(sun); got != want {
		t.Errorf("Sunset = %q, want %q", got, want)
	}
	// Discovery documents outside the api base path are not tagged.
	if h := doGet(rt, "/.well-known/suzume-mcp").Header().Get("Deprecation"); h != "" {
		t.Errorf("well-known index must not carry Deprecation, got %q", h)
	}

	// After sunset_at every request under the api Profile is 410 SV_REQ303
	// with the same headers.
	clk.Set(sun.Add(time.Second))
	recGone := doGet(rt, "/api/v0/meta")
	assertCatalogError(t, recGone, http.StatusGone, "SV_REQ303")
	if recGone.Header().Get("Deprecation") != httpapi.DeprecationHeaderValue(dep) ||
		recGone.Header().Get("Sunset") != httpapi.SunsetHeaderValue(sun) {
		t.Errorf("410 headers = Deprecation %q Sunset %q", recGone.Header().Get("Deprecation"), recGone.Header().Get("Sunset"))
	}
	// The Profile manifest itself is still discoverable (not under /api/v0).
	if got := doGet(rt, "/profiles/api/profile.json").Code; got != http.StatusOK {
		t.Errorf("manifest status = %d, want 200", got)
	}
}

func TestMetaFeatureKeysMatchProfileManifestFeatures(t *testing.T) {
	// Fixed correspondence between the config keys named in the Profile
	// manifests' features[] and the keys of GET /api/v0/meta features{}.
	// Compatibility doc §4: "go の profile.json の features[] と features の
	// キーの対応関係をテストで固定する".
	configKeyToMetaKey := map[string]string{
		"oauth.dcr_mode":            "oauth.dcr",
		"oauth.cimd_enabled":        "oauth.cimd",
		"mcp.static_bearer_enabled": "mcp.static_bearer",
		"mcp.ai_tools_enabled":      "mcp.ai_tools",
		"console.reauth_ttl_sec":    "console.reauth_ttl_sec",
		"api.uploads_enabled":       "api.uploads",
		"api.events_long_poll_sec":  "api.events_long_poll",
	}
	// Manifest config keys that intentionally have no meta features key.
	noMetaKey := map[string]bool{
		"console.mfa":                  true,
		"console.access_token_ttl_sec": true,
		"console.session_idle_ttl_sec": true,
		"console.session_max_ttl_sec":  true,
		"console.refresh_rotation":     true,
		"console.allowed_origins":      true,
	}

	rt := newTestRouter(t, Options{})
	meta := decodeJSON(t, doGet(rt, "/api/v0/meta"))
	features := meta["features"].(map[string]any)

	seenMetaKeys := map[string]string{}
	for _, id := range ProfileIDs() {
		m, ok := Manifest(id)
		if !ok {
			t.Fatalf("manifest %s missing", id)
		}
		for _, f := range m.Features {
			if metaKey, mapped := configKeyToMetaKey[f.ConfigKey]; mapped {
				v, present := features[metaKey]
				if !present {
					t.Errorf("%s feature %q (config %s): meta features[%q] missing", id, f.ID, f.ConfigKey, metaKey)
					continue
				}
				if prev, dup := seenMetaKeys[metaKey]; dup {
					t.Errorf("meta key %q claimed by both %s and %s", metaKey, prev, f.ConfigKey)
				}
				seenMetaKeys[metaKey] = f.ConfigKey
				_ = v
				continue
			}
			if !noMetaKey[f.ConfigKey] {
				t.Errorf("%s feature %q uses config key %q which is in neither the mapping nor the no-meta-key list; decide its /api/v0/meta correspondence", id, f.ID, f.ConfigKey)
			}
		}
	}
	for configKey := range configKeyToMetaKey {
		found := false
		for _, v := range seenMetaKeys {
			if v == configKey {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("mapping entry %q does not correspond to any manifest feature", configKey)
		}
	}
	// Every mapped meta key exists; the reverse (meta keys without a manifest
	// feature: protocol/board/node constants) is documented in the PR.
	if len(seenMetaKeys) != len(configKeyToMetaKey) {
		t.Errorf("mapped %d meta keys, want %d", len(seenMetaKeys), len(configKeyToMetaKey))
	}
}

func TestMetaHandlerMethodAndHeaders(t *testing.T) {
	rt := newTestRouter(t, Options{})
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/meta", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", rec.Header().Get("X-Content-Type-Options"))
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Errorf("X-Request-ID missing")
	}
	assertCatalogError(t, doMethod(rt, http.MethodPost, "/api/v0/meta"), http.StatusMethodNotAllowed, "SV_REQ302")
}
