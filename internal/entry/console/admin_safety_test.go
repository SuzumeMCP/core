package consoleentry

import (
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-D3 (M-03): HTTP coverage for the Console MCP alias CRUD handlers
// (GET/POST /console/v0/mcp-aliases, DELETE /console/v0/mcp-aliases/{id}).
func TestMCPAliasesConsoleCRUDHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()

	// --- authentication ---
	// No session cookie -> 401 CO_AUT205 on every method.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, PathMCPAliases, ""},
		{http.MethodPost, PathMCPAliases, `{"alias":"probe","operation":"x.acme.tools.probe"}`},
		{http.MethodDelete, PathMCPAliases + "/al_x", ""},
	} {
		rec := e.do(tc.method, tc.path, tc.body, nil)
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
			t.Errorf("%s %s without session = %d %s, want 401 CO_AUT205", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// A Bearer token (even a valid principal token) cannot access the Console
	// API -> 403 CO_AUT201 before any session check.
	now := e.clock.Now().Unix()
	rawToken := "ai-token-value-0123456789abcdef"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_01JQZ00000000000000000001", TokenHash: testSHA256Hex(rawToken),
		TokenType: store.TokenTypeAccess, PrincipalID: testAdminID, Audience: "mcp",
		Scope: "mcp", IssuedAt: now, ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatalf("InsertToken: %v", err)
	}
	rec := e.do(http.MethodGet, PathMCPAliases, "", header{"Authorization": "Bearer " + rawToken})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT201" {
		t.Fatalf("GET mcp-aliases with Bearer = %d %s, want 403 CO_AUT201", rec.Code, rec.Body.String())
	}

	// GET needs only the session and starts with an empty alias list.
	rec = e.do(http.MethodGet, PathMCPAliases, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET mcp-aliases = %d %s", rec.Code, rec.Body.String())
	}
	etag0 := rec.Header().Get("ETag")
	if etag0 == "" {
		t.Fatal("GET mcp-aliases returned no ETag header")
	}
	body := decodeBody(t, rec)
	if v, ok := body["aliases"].([]any); !ok || len(v) != 0 {
		t.Fatalf("initial aliases = %v, want empty array", body["aliases"])
	}

	// --- reauth gate on POST ---
	createBody := `{"alias":"probe","operation":"x.acme.tools.probe","node_id":"node_n1","description":"Probe the node"}`
	// Missing reauth header -> 403 CO_AUT202.
	rec = e.do(http.MethodPost, PathMCPAliases, createBody, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("POST mcp-aliases without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// Reauth token of another reusable scope -> 403 CO_AUT202.
	wrongScope := e.reauth(ls, secret, consoleauth.ScopeFeaturesWrite, "")
	rec = e.do(http.MethodPost, PathMCPAliases, createBody, withReauth(ls, wrongScope), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("POST mcp-aliases with features.write reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// --- create (mcp_aliases.write is reusable: the same token works twice) ---
	reauthTok := e.reauth(ls, secret, consoleauth.ScopeMCPAliasesWrite, "")
	rec = e.do(http.MethodPost, PathMCPAliases, createBody, withReauth(ls, reauthTok), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST mcp-aliases = %d %s, want 201", rec.Code, rec.Body.String())
	}
	created := decodeBody(t, rec)
	id1, _ := created["id"].(string)
	if !strings.HasPrefix(id1, "al_") {
		t.Fatalf("created alias id = %q, want al_ prefix", id1)
	}
	if created["alias"] != "probe" || created["operation"] != "x.acme.tools.probe" || created["node_id"] != "node_n1" || created["description"] != "Probe the node" {
		t.Fatalf("created alias = %v", created)
	}

	// Same reusable token: a second alias without node_id is accepted too.
	rec = e.do(http.MethodPost, PathMCPAliases, `{"alias":"probe_any","operation":"x.acme.tools.probe"}`, withReauth(ls, reauthTok), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second mcp-alias with reused reusable reauth = %d %s, want 201", rec.Code, rec.Body.String())
	}
	id2, _ := decodeBody(t, rec)["id"].(string)
	if !strings.HasPrefix(id2, "al_") || id2 == id1 {
		t.Fatalf("second alias id = %q, want a new al_ id", id2)
	}

	// --- list shows both aliases and a changed ETag ---
	rec = e.do(http.MethodGet, PathMCPAliases, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET mcp-aliases after create = %d %s", rec.Code, rec.Body.String())
	}
	if etag := rec.Header().Get("ETag"); etag == "" || etag == etag0 {
		t.Fatalf("ETag after create = %q, want a new ETag (was %q)", etag, etag0)
	}
	listed, _ := decodeBody(t, rec)["aliases"].([]any)
	if len(listed) != 2 {
		t.Fatalf("listed aliases = %d, want 2", len(listed))
	}
	seen := map[string]map[string]any{}
	for _, item := range listed {
		m, _ := item.(map[string]any)
		if name, _ := m["alias"].(string); name != "" {
			seen[name] = m
		}
	}
	if seen["probe"] == nil || seen["probe"]["node_id"] != "node_n1" || seen["probe"]["description"] != "Probe the node" {
		t.Fatalf("listed probe alias = %v", seen["probe"])
	}
	if seen["probe_any"] == nil {
		t.Fatalf("listed aliases missing probe_any: %v", listed)
	}

	// --- invalid input ---
	invalid := []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{"malformed JSON", `{not json`, http.StatusBadRequest, "SV_REQ101"},
		{"empty body", ``, http.StatusBadRequest, "SV_REQ101"},
		{"invalid alias name", `{"alias":"Bad-Alias","operation":"x.acme.tools.probe"}`, http.StatusBadRequest, "SV_REQ102"},
		{"missing alias", `{"operation":"x.acme.tools.probe"}`, http.StatusBadRequest, "SV_REQ102"},
		{"non x.* operation", `{"alias":"std_alias","operation":"std.fs.read"}`, http.StatusBadRequest, "SV_REQ102"},
		{"dev.* operation", `{"alias":"dev_alias","operation":"dev.acme.echo"}`, http.StatusBadRequest, "SV_REQ102"},
		{"duplicate alias", `{"alias":"probe","operation":"x.acme.tools.probe"}`, http.StatusConflict, "SV_REQ401"},
		{"description too long", `{"alias":"longdesc","operation":"x.acme.tools.probe","description":"` + strings.Repeat("a", 1025) + `"}`, http.StatusBadRequest, "SV_REQ102"},
	}
	for _, tc := range invalid {
		rec := e.do(http.MethodPost, PathMCPAliases, tc.body, withReauth(ls, reauthTok), ls.cookie)
		if rec.Code != tc.status || errorCode(t, rec) != tc.code {
			t.Errorf("POST mcp-aliases (%s) = %d %s, want %d %s", tc.name, rec.Code, rec.Body.String(), tc.status, tc.code)
		}
	}
	// Wrong Content-Type -> 415 SV_REQ103.
	badCT := withReauth(ls, reauthTok)
	badCT["Content-Type"] = "text/plain"
	rec = e.do(http.MethodPost, PathMCPAliases, createBody, badCT, ls.cookie)
	if rec.Code != http.StatusUnsupportedMediaType || errorCode(t, rec) != "SV_REQ103" {
		t.Fatalf("POST mcp-aliases wrong content type = %d %s, want 415 SV_REQ103", rec.Code, rec.Body.String())
	}

	// --- delete requires reauth ---
	deletePath1 := PathMCPAliases + "/" + id1
	rec = e.do(http.MethodDelete, deletePath1, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("DELETE mcp-alias without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, deletePath1, "", withReauth(ls, wrongScope), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("DELETE mcp-alias with features.write reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, deletePath1, "", withReauth(ls, reauthTok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE mcp-alias = %d %s, want 200", rec.Code, rec.Body.String())
	}
	del := decodeBody(t, rec)
	if del["id"] != id1 || del["status"] != "deleted" {
		t.Fatalf("DELETE mcp-alias body = %v", del)
	}

	// List now holds only the remaining alias.
	rec = e.do(http.MethodGet, PathMCPAliases, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET mcp-aliases after delete = %d %s", rec.Code, rec.Body.String())
	}
	listed, _ = decodeBody(t, rec)["aliases"].([]any)
	if len(listed) != 1 {
		t.Fatalf("aliases after delete = %d, want 1", len(listed))
	}
	if m, _ := listed[0].(map[string]any); m["alias"] != "probe_any" || m["id"] != id2 {
		t.Fatalf("remaining alias = %v, want probe_any/%s", listed[0], id2)
	}

	// --- 404: deleting an already deleted or unknown id ---
	for _, id := range []string{id1, "al_does_not_exist"} {
		rec = e.do(http.MethodDelete, PathMCPAliases+"/"+id, "", withReauth(ls, reauthTok), ls.cookie)
		if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
			t.Errorf("DELETE mcp-alias %s = %d %s, want 404 CO_RES301", id, rec.Code, rec.Body.String())
		}
	}
}
