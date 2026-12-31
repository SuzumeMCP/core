package discovery

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/httpapi"
)

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// insertion sort keeps the test dependency-free
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func TestWellKnownIndexIsIndexOnly(t *testing.T) {
	rt := newTestRouter(t, Options{})
	rec := doGet(rt, "/.well-known/suzume-mcp")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	body := decodeJSON(t, rec)

	if got := strings.Join(sortedKeys(body), ","); got != "canonical,index_only,profiles,schema,server" {
		t.Fatalf("top-level keys = %s, want only the index fields", got)
	}
	if body["schema"] != "suzumemcp.well-known/0.1" {
		t.Errorf("schema = %v", body["schema"])
	}
	if body["index_only"] != true {
		t.Errorf("index_only = %v, want true", body["index_only"])
	}
	if body["canonical"] != "profiles/{id}/profile.json" {
		t.Errorf("canonical = %v", body["canonical"])
	}
	for _, forbidden := range []string{"profile_manifests", "supported_snp", "base_specs", "errors\":{\"errors"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Errorf("index inlines manifest content (%q)", forbidden)
		}
	}

	server, _ := body["server"].(map[string]any)
	if server == nil {
		t.Fatalf("server missing")
	}
	for _, k := range []string{"name", "version", "experimental", "lifecycle", "token_format", "errors"} {
		if _, ok := server[k]; !ok {
			t.Errorf("server.%s missing", k)
		}
	}
	if server["name"] != "SuzumeMCP" || server["version"] != "0.1.0" {
		t.Errorf("server name/version = %v/%v", server["name"], server["version"])
	}
	exp, _ := server["experimental"].(map[string]any)
	if exp == nil || exp["enabled"] != false || exp["master_config_key"] != "experimental.enabled" {
		t.Errorf("server.experimental = %v", server["experimental"])
	}
	lifecycle, _ := server["lifecycle"].(map[string]any)
	if lifecycle == nil {
		t.Fatalf("server.lifecycle missing")
	}
	if lifecycle["deprecation_header"] != "Deprecation" || lifecycle["sunset_header"] != "Sunset" {
		t.Errorf("lifecycle headers = %v / %v", lifecycle["deprecation_header"], lifecycle["sunset_header"])
	}
	if lifecycle["sunset_http_status"] != float64(410) || lifecycle["sunset_error_code"] != "SV_REQ303" {
		t.Errorf("lifecycle sunset = %v / %v", lifecycle["sunset_http_status"], lifecycle["sunset_error_code"])
	}
	tokenFormat, _ := server["token_format"].(map[string]any)
	if tokenFormat == nil || tokenFormat["type"] != "opaque" {
		t.Errorf("server.token_format = %v", server["token_format"])
	}
	errs, _ := server["errors"].(map[string]any)
	if errs == nil {
		t.Fatalf("server.errors missing")
	}
	common, _ := errs["common"].(map[string]any)
	if common == nil || common["count"] != float64(58) || common["url"] != "/errors/sv.json" {
		t.Errorf("server.errors.common = %v", errs["common"])
	}
	np, _ := errs["node_protocol"].(map[string]any)
	if np == nil || np["count"] != float64(55) || np["url"] != "/errors/np.json" {
		t.Errorf("server.errors.node_protocol = %v", errs["node_protocol"])
	}

	profiles, _ := body["profiles"].([]any)
	if len(profiles) != 4 {
		t.Fatalf("profiles length = %d, want 4", len(profiles))
	}
	wantOrder := []string{"mcp", "console", "api", "board"}
	wantEndpoint := map[string]string{"mcp": "/mcp", "console": "/console/v0", "api": "/api/v0", "board": "/board/v0"}
	for i, raw := range profiles {
		p, _ := raw.(map[string]any)
		if p == nil {
			t.Fatalf("profiles[%d] is not an object", i)
		}
		if got := strings.Join(sortedKeys(p), ","); got != "enabled,endpoint,errors_url,id,manifest_url" {
			t.Errorf("profiles[%d] keys = %s", i, got)
		}
		id, _ := p["id"].(string)
		if id != wantOrder[i] {
			t.Errorf("profiles[%d].id = %v, want %s", i, p["id"], wantOrder[i])
		}
		if p["endpoint"] != wantEndpoint[id] {
			t.Errorf("%s endpoint = %v, want %s", id, p["endpoint"], wantEndpoint[id])
		}
		if p["manifest_url"] != "/profiles/"+id+"/profile.json" {
			t.Errorf("%s manifest_url = %v", id, p["manifest_url"])
		}
		if p["errors_url"] != "/profiles/"+id+"/errors.json" {
			t.Errorf("%s errors_url = %v", id, p["errors_url"])
		}
		if p["enabled"] != true {
			t.Errorf("%s enabled = %v, want true", id, p["enabled"])
		}
		// The canonical URLs the index points at really resolve.
		if rec := doGet(rt, "/profiles/"+id+"/profile.json"); rec.Code != http.StatusOK {
			t.Errorf("%s manifest_url did not resolve: %d", id, rec.Code)
		}
		if rec := doGet(rt, "/profiles/"+id+"/errors.json"); rec.Code != http.StatusOK {
			t.Errorf("%s errors_url did not resolve: %d", id, rec.Code)
		}
	}

	// With default settings the served index equals the structured golden.
	if !jsonEqual(t, "index vs docs/structured/profiles/index.json", rec.Body.Bytes(), docsStructured(t, "profiles/index.json")) {
		t.Errorf("served index differs from docs/structured/profiles/index.json")
	}
}

func TestWellKnownIndexReflectsExperimentalGate(t *testing.T) {
	// Master OFF, experimental Board toggle stored true: listed disabled.
	off := configWith(t, map[string]string{
		"experimental.enabled":  "false",
		"experimental.features": "profile.board=true",
	})
	exp := map[httpapi.ProfileID]string{httpapi.ProfileBoard: "profile.board"}
	rt := newTestRouter(t, Options{Config: off, Gate: httpapi.NewGate(off.FeatureView(), exp)})
	body := decodeJSON(t, doGet(rt, "/.well-known/suzume-mcp"))
	if got := body["server"].(map[string]any)["experimental"].(map[string]any)["enabled"]; got != false {
		t.Fatalf("experimental.enabled = %v, want false", got)
	}
	enabled := map[string]bool{}
	for _, raw := range body["profiles"].([]any) {
		p := raw.(map[string]any)
		enabled[p["id"].(string)] = p["enabled"].(bool)
	}
	if enabled["board"] {
		t.Fatalf("board must be listed enabled:false while the master switch is off")
	}
	if !enabled["mcp"] || !enabled["console"] || !enabled["api"] {
		t.Fatalf("standard profiles must stay enabled: %v", enabled)
	}

	// Master ON + toggle true: listed enabled.
	on := configWith(t, map[string]string{
		"experimental.enabled":  "true",
		"experimental.features": "profile.board=true",
	})
	rtOn := newTestRouter(t, Options{Config: on, Gate: httpapi.NewGate(on.FeatureView(), exp)})
	bodyOn := decodeJSON(t, doGet(rtOn, "/.well-known/suzume-mcp"))
	if got := bodyOn["server"].(map[string]any)["experimental"].(map[string]any)["enabled"]; got != true {
		t.Fatalf("experimental.enabled = %v, want true", got)
	}
	for _, raw := range bodyOn["profiles"].([]any) {
		p := raw.(map[string]any)
		if p["id"] == "board" && p["enabled"] != true {
			t.Fatalf("board must be listed enabled:true when master ON + toggle true")
		}
	}
}

func TestNoJWKSAndUnknownRoutesAre404SVReq301(t *testing.T) {
	rt := newTestRouter(t, Options{})
	for _, path := range []string{
		"/.well-known/jwks.json",
		"/.well-known/openid-configuration",
		"/.well-known/oauth-protected-resource/console",
		"/.well-known/oauth-protected-resource/unknown",
		"/.well-known/suzume-mcp/extra",
		"/profiles/unknown/profile.json",
		"/profiles/unknown/errors.json",
		"/profiles/MCP/profile.json",
		"/profiles/mcp/other.json",
		"/errors/unknown.json",
		"/errors/sv.json/extra",
		"/api/v0/unknown",
		"/nope",
	} {
		rec := doGet(rt, path)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
		body := decodeJSON(t, rec)
		if body["code"] != "SV_REQ301" || body["name"] != "NOT_FOUND" {
			t.Fatalf("%s: body = %v, want SV_REQ301 NOT_FOUND", path, body)
		}
		if strings.Contains(strings.ToLower(rec.Body.String()), "jwks_uri") {
			t.Fatalf("%s: unexpected jwks content", path)
		}
	}
}

func TestDiscoveryMethodsAndAllowHeader(t *testing.T) {
	rt := newTestRouter(t, Options{})
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/.well-known/suzume-mcp"},
		{http.MethodDelete, "/.well-known/suzume-node"},
		{http.MethodPut, "/.well-known/oauth-authorization-server"},
		{http.MethodPost, "/api/v0/meta"},
		{http.MethodPost, "/profiles/mcp/profile.json"},
		{http.MethodDelete, "/errors/sv.json"},
	} {
		rec := doMethod(rt, tc.method, tc.path)
		assertCatalogError(t, rec, http.StatusMethodNotAllowed, "SV_REQ302")
		if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
			t.Errorf("%s %s: Allow = %q, want %q", tc.method, tc.path, allow, "GET, HEAD")
		}
	}
	// HEAD is accepted on every GET route.
	for _, path := range []string{"/.well-known/suzume-mcp", "/api/v0/meta", "/profiles/mcp/profile.json", "/errors/np.json"} {
		rec := doMethod(rt, http.MethodHead, path)
		if rec.Code != http.StatusOK {
			t.Errorf("HEAD %s: status = %d, want 200", path, rec.Code)
		}
	}
}

func TestOAuthAuthorizationServerMetadata(t *testing.T) {
	cfg := configWith(t, map[string]string{"public_url": "https://suzumemcp.example"})
	rt := newTestRouter(t, Options{Config: cfg})
	rec := doGet(rt, "/.well-known/oauth-authorization-server")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	body := decodeJSON(t, rec)

	const base = "https://suzumemcp.example"
	if body["issuer"] != base {
		t.Errorf("issuer = %v, want %s", body["issuer"], base)
	}
	for key, want := range map[string]string{
		"authorization_endpoint": base + "/authorize",
		"token_endpoint":         base + "/token",
		"revocation_endpoint":    base + "/revoke",
	} {
		if body[key] != want {
			t.Errorf("%s = %v, want %s", key, body[key], want)
		}
	}
	if body["client_id_metadata_document_supported"] != true {
		t.Errorf("client_id_metadata_document_supported = %v, want true", body["client_id_metadata_document_supported"])
	}
	if body["authorization_response_iss_parameter_supported"] != true {
		t.Errorf("authorization_response_iss_parameter_supported = %v, want true", body["authorization_response_iss_parameter_supported"])
	}
	pkce, _ := body["code_challenge_methods_supported"].([]any)
	if len(pkce) != 1 || pkce[0] != "S256" {
		t.Errorf("code_challenge_methods_supported = %v, want [S256]", body["code_challenge_methods_supported"])
	}
	dpop, _ := body["dpop_signing_alg_values_supported"].([]any)
	if len(dpop) != 1 || dpop[0] != "ES256" {
		t.Errorf("dpop_signing_alg_values_supported = %v, want [ES256]", body["dpop_signing_alg_values_supported"])
	}
	// DCR is deprecated compatibility only and disabled by default:
	// no registration_endpoint is advertised, and the policy states it.
	if _, present := body["registration_endpoint"]; present {
		t.Errorf("registration_endpoint must be omitted while oauth.dcr_mode is disabled")
	}
	pol, _ := body["suzumemcp_registration_policy"].(map[string]any)
	if pol == nil {
		t.Fatalf("suzumemcp_registration_policy missing")
	}
	if pol["recommended"] != "cimd" || pol["cimd_enabled"] != true {
		t.Errorf("registration policy = %v", pol)
	}
	dcr, _ := pol["dcr"].(map[string]any)
	if dcr == nil || dcr["mode"] != "disabled" || dcr["default"] != "disabled" || dcr["deprecated"] != true {
		t.Errorf("registration policy dcr = %v", pol["dcr"])
	}
	// No JWKS for opaque tokens.
	if _, present := body["jwks_uri"]; present {
		t.Errorf("jwks_uri must not be published (opaque tokens only)")
	}
	grants, _ := body["grant_types_supported"].([]any)
	joined := ""
	for _, g := range grants {
		joined += g.(string) + " "
	}
	if !strings.Contains(joined, "authorization_code") || !strings.Contains(joined, "refresh_token") {
		t.Errorf("grant_types_supported = %v", body["grant_types_supported"])
	}

	// DCR enabled: registration_endpoint appears and the mode is reflected.
	open := configWith(t, map[string]string{
		"public_url":         "https://suzumemcp.example",
		"oauth.dcr_mode":     "open",
		"oauth.cimd_enabled": "false",
	})
	rtOpen := newTestRouter(t, Options{Config: open})
	bodyOpen := decodeJSON(t, doGet(rtOpen, "/.well-known/oauth-authorization-server"))
	if bodyOpen["registration_endpoint"] != base+"/register" {
		t.Errorf("registration_endpoint = %v, want %s/register", bodyOpen["registration_endpoint"], base)
	}
	polOpen := bodyOpen["suzumemcp_registration_policy"].(map[string]any)
	dcrOpen := polOpen["dcr"].(map[string]any)
	if dcrOpen["mode"] != "open" || polOpen["cimd_enabled"] != false {
		t.Errorf("policy with dcr open/cimd off = %v", polOpen)
	}

	// With public_url unset the https Host of the request is the fallback base.
	rtHost := newTestRouter(t, Options{})
	req := httptest.NewRequest(http.MethodGet, "https://dev.example:8443/.well-known/oauth-authorization-server", nil)
	recHost := httptest.NewRecorder()
	rtHost.ServeHTTP(recHost, req)
	if got := decodeJSON(t, recHost)["issuer"]; got != "https://dev.example:8443" {
		t.Errorf("host-derived issuer = %v", got)
	}
}

func TestOAuthProtectedResourceMetadata(t *testing.T) {
	cfg := configWith(t, map[string]string{"public_url": "https://suzumemcp.example"})
	rt := newTestRouter(t, Options{Config: cfg})
	const base = "https://suzumemcp.example"

	cases := []struct {
		path     string
		resource string
	}{
		{"/.well-known/oauth-protected-resource", base},
		{"/.well-known/oauth-protected-resource/mcp", base + "/mcp"},
		{"/.well-known/oauth-protected-resource/api", base + "/api/v0"},
		{"/.well-known/oauth-protected-resource/board", base + "/board/v0"},
	}
	for _, tc := range cases {
		rec := doGet(rt, tc.path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", tc.path, rec.Code)
		}
		body := decodeJSON(t, rec)
		if body["resource"] != tc.resource {
			t.Errorf("%s: resource = %v, want %s", tc.path, body["resource"], tc.resource)
		}
		servers, _ := body["authorization_servers"].([]any)
		if len(servers) != 1 || servers[0] != base {
			t.Errorf("%s: authorization_servers = %v, want [%s]", tc.path, body["authorization_servers"], base)
		}
		methods, _ := body["bearer_methods_supported"].([]any)
		if len(methods) != 1 || methods[0] != "header" {
			t.Errorf("%s: bearer_methods_supported = %v", tc.path, body["bearer_methods_supported"])
		}
		dpop, _ := body["dpop_signing_alg_values_supported"].([]any)
		if len(dpop) != 1 || dpop[0] != "ES256" {
			t.Errorf("%s: dpop_signing_alg_values_supported = %v", tc.path, body["dpop_signing_alg_values_supported"])
		}
		if name, _ := body["resource_name"].(string); name == "" {
			t.Errorf("%s: resource_name missing", tc.path)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Errorf("%s: Content-Type = %q", tc.path, ct)
		}
	}
	// console has no OAuth protected resource document.
	assertCatalogError(t, doGet(rt, "/.well-known/oauth-protected-resource/console"), http.StatusNotFound, "SV_REQ301")
}

func TestSuzumeNodeDiscoveryStaticPartAndHooks(t *testing.T) {
	cfg := configWith(t, map[string]string{"public_url": "https://suzumemcp.example"})
	rt := newTestRouter(t, Options{Config: cfg})
	rec := doGet(rt, "/.well-known/suzume-node")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := decodeJSON(t, rec)
	if body["schema"] != NodeDiscoverySchema || body["protocol"] != "snp" {
		t.Errorf("schema/protocol = %v/%v", body["schema"], body["protocol"])
	}
	if body["endpoint"] != "https://suzumemcp.example/node/v0" {
		t.Errorf("endpoint = %v", body["endpoint"])
	}
	if body["current_contract"] != "0.2.0" || body["supported_range"] != ">=0.2.0 <1.0.0" {
		t.Errorf("contract = %v / %v", body["current_contract"], body["supported_range"])
	}
	// PR-05 publishes the static part: signed_bundle null, disabled [].
	if v, present := body["signed_bundle"]; !present || v != nil {
		t.Errorf("signed_bundle = %v (present=%v), want null", v, present)
	}
	disabled, ok := body["disabled"].([]any)
	if !ok || len(disabled) != 0 {
		t.Errorf("disabled = %v, want [] (not null)", body["disabled"])
	}
	if !strings.Contains(rec.Body.String(), `"disabled":[]`) || !strings.Contains(rec.Body.String(), `"signed_bundle":null`) {
		t.Errorf("body = %s", rec.Body.String())
	}

	// The PR-10 hooks feed signed_bundle and disabled[].
	rtHooks := newTestRouter(t, Options{
		Config: cfg,
		Node: NodeDiscoveryHooks{
			SignedBundle: func() any {
				return map[string]any{"url": "https://suzumemcp.example/snp/bundle.json", "sha256": "abc"}
			},
			Disabled: func() []string { return []string{"dev.shell"} },
		},
	})
	bodyHooks := decodeJSON(t, doGet(rtHooks, "/.well-known/suzume-node"))
	sb, _ := bodyHooks["signed_bundle"].(map[string]any)
	if sb == nil || sb["sha256"] != "abc" {
		t.Errorf("signed_bundle hook not reflected: %v", bodyHooks["signed_bundle"])
	}
	dis, _ := bodyHooks["disabled"].([]any)
	if len(dis) != 1 || dis[0] != "dev.shell" {
		t.Errorf("disabled hook not reflected: %v", bodyHooks["disabled"])
	}
	// A nil Disabled return still publishes [] rather than null.
	rtNil := newTestRouter(t, Options{
		Config: cfg,
		Node:   NodeDiscoveryHooks{Disabled: func() []string { return nil }},
	})
	if v, ok := decodeJSON(t, doGet(rtNil, "/.well-known/suzume-node"))["disabled"].([]any); !ok || len(v) != 0 {
		t.Errorf("nil Disabled hook must publish []")
	}
}

func TestRegisterNilRouter(t *testing.T) {
	if err := Register(nil, Options{}); err == nil {
		t.Fatalf("Register(nil) must fail")
	}
}

func TestDiscoveryRoutesListed(t *testing.T) {
	rt := newTestRouter(t, Options{})
	routes := map[string]bool{}
	for _, r := range rt.Routes() {
		routes[r] = true
	}
	for _, want := range []string{
		"/.well-known/suzume-mcp", "/.well-known/suzume-node",
		"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-protected-resource/api", "/.well-known/oauth-protected-resource/board",
		"/.well-known/oauth-authorization-server", "/profiles/{id}/profile.json",
		"/profiles/{id}/errors.json", "/errors/sv.json", "/errors/np.json", "/api/v0/meta",
	} {
		if !routes[want] {
			t.Errorf("route %s not registered", want)
		}
	}
	if routes["/.well-known/jwks.json"] {
		t.Errorf("JWKS route must not exist")
	}
}

func TestDiscoveryJSONIsValidUTF8Object(t *testing.T) {
	rt := newTestRouter(t, Options{})
	for _, path := range []string{
		"/.well-known/suzume-mcp", "/.well-known/suzume-node",
		"/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server",
		"/api/v0/meta", "/profiles/mcp/profile.json", "/errors/np.json",
	} {
		rec := doGet(rt, path)
		var v any
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Errorf("%s: invalid JSON: %v", path, err)
		}
		if _, ok := v.(map[string]any); !ok {
			t.Errorf("%s: body is not a JSON object", path)
		}
	}
}
