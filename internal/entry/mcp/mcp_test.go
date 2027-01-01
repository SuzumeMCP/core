package mcpentry

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModernStatelessToolsListAndGolden(t *testing.T) {
	e := newMCPEnv(t)
	rec, env := e.modernToolsList("ai_1")
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("modern tools/list = %d %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Tools []WireTool `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		t.Fatalf("tools result: %v", err)
	}
	names := make([]string, 0, len(result.Tools))
	for _, tl := range result.Tools {
		names = append(names, tl.Name)
	}
	if len(result.Tools) != 55 {
		t.Errorf("default tools/list has %d tools, want 55", len(result.Tools))
	}
	for _, want := range []string{"guides_list", "guide_get", "guide_propose", "guide_proposals_list", "guide_proposal_get"} {
		if !containsString(names, want) {
			t.Errorf("standard guide tool %s missing from tools/list", want)
		}
	}
	for _, ai := range []string{"ai_models_list", "ai_task", "ai_tasks_list", "ai_result"} {
		if containsString(names, ai) {
			t.Errorf("ai tool %s exposed while mcp.ai_tools_enabled=false", ai)
		}
	}
	compareGolden(t, "tools_list_default.golden.json", env.Result)

	// ai_tools_enabled=true (config): ai_* appear in tools/list.
	e2 := newMCPEnv(t, withAIToolsEnabled)
	rec2, env2 := e2.modernToolsList("ai_1")
	if rec2.Code != http.StatusOK || env2.Error != nil {
		t.Fatalf("ai-enabled tools/list = %d %s", rec2.Code, rec2.Body.String())
	}
	var result2 struct {
		Tools []WireTool `json:"tools"`
	}
	if err := json.Unmarshal(env2.Result, &result2); err != nil {
		t.Fatalf("tools result: %v", err)
	}
	names2 := make([]string, 0, len(result2.Tools))
	for _, tl := range result2.Tools {
		names2 = append(names2, tl.Name)
	}
	if len(result2.Tools) != 59 {
		t.Errorf("ai-enabled tools/list has %d tools, want 59", len(result2.Tools))
	}
	for _, ai := range []string{"ai_models_list", "ai_task", "ai_tasks_list", "ai_result"} {
		if !containsString(names2, ai) {
			t.Errorf("ai tool %s missing from ai-enabled tools/list", ai)
		}
	}
	compareGolden(t, "tools_list_ai_enabled.golden.json", env2.Result)
}

func compareGolden(t *testing.T, name string, got json.RawMessage) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(path, append([]byte(got), '\n'), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run UPDATE_GOLDEN=1 go test ./internal/entry/mcp)", name, err)
	}
	if strings.TrimSpace(string(got)) != strings.TrimSpace(string(want)) {
		t.Errorf("tools/list result differs from %s", name)
	}
}

func TestProtocolVersionsAndJSONRPCErrors(t *testing.T) {
	e := newMCPEnv(t)

	// Legacy initialize negotiates each of the three supported Legacy versions.
	for _, ver := range LegacyVersions {
		h := e.auth("ai_1")
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + ver + `","capabilities":{"roots":{}},"clientInfo":{"name":"t","version":"1"}}}`
		rec := e.do(http.MethodPost, "/mcp", []byte(body), h)
		if rec.Code != http.StatusOK {
			t.Fatalf("initialize %s = %d %s", ver, rec.Code, rec.Body.String())
		}
		env := decodeEnvelope(t, rec.Body.Bytes())
		if env.Error != nil {
			t.Fatalf("initialize %s error: %+v", ver, env.Error)
		}
		var res struct {
			ProtocolVersion string         `json:"protocolVersion"`
			Capabilities    map[string]any `json:"capabilities"`
			ServerInfo      map[string]any `json:"serverInfo"`
		}
		if err := json.Unmarshal(env.Result, &res); err != nil {
			t.Fatalf("initialize result: %v", err)
		}
		if res.ProtocolVersion != ver {
			t.Errorf("initialize %s negotiated to %q", ver, res.ProtocolVersion)
		}
		sid := rec.Header().Get("Mcp-Session-Id")
		if sid == "" {
			t.Fatalf("initialize %s returned no Mcp-Session-Id", ver)
		}
		// Legacy tools/list with the session id (no modern headers).
		h2 := e.auth("ai_1")
		h2["Mcp-Session-Id"] = sid
		rec2 := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), h2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("legacy tools/list %s = %d %s", ver, rec2.Code, rec2.Body.String())
		}
		env2 := decodeEnvelope(t, rec2.Body.Bytes())
		if env2.Error != nil || !strings.Contains(string(env2.Result), "tools") {
			t.Fatalf("legacy tools/list %s: %s", ver, rec2.Body.String())
		}
		// Legacy protocol header mismatch is -32020 MC_PRO102.
		h3 := e.auth("ai_1")
		h3["Mcp-Session-Id"] = sid
		other := "2025-03-26"
		if ver == other {
			other = "2025-06-18"
		}
		h3["MCP-Protocol-Version"] = other
		rec3 := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`), h3)
		env3 := decodeEnvelope(t, rec3.Body.Bytes())
		if rec3.Code != http.StatusBadRequest || env3.Error == nil || env3.Error.Code != -32020 || env3.Error.Data["suzume_code"] != "MC_PRO102" {
			t.Fatalf("legacy header mismatch %s: %d %s", ver, rec3.Code, rec3.Body.String())
		}
	}

	// Unsupported Legacy initialize negotiates to 2025-11-25 (no error).
	{
		rec := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}`), e.auth("ai_1"))
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("negotiation initialize: %d %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(string(env.Result), `"protocolVersion":"2025-11-25"`) {
			t.Fatalf("negotiated version = %s, want 2025-11-25", env.Result)
		}
		if rec.Header().Get("Mcp-Session-Id") == "" {
			t.Fatalf("negotiated initialize returned no session id")
		}
	}

	// Unknown method: -32601, HTTP 404 modern / HTTP 200 Legacy.
	{
		h := e.auth("ai_1")
		for k, v := range modernHeaders("bogus/method", "") {
			h[k] = v
		}
		rec := e.do(http.MethodPost, "/mcp", modernBody(1, "bogus/method", nil, nil), h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusNotFound || env.Error == nil || env.Error.Code != -32601 {
			t.Fatalf("modern unknown method = %d %s, want 404 -32601", rec.Code, rec.Body.String())
		}
		// Legacy session unknown method: HTTP 200 -32601.
		recInit := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}`), e.auth("ai_1"))
		sid := recInit.Header().Get("Mcp-Session-Id")
		h2 := e.auth("ai_1")
		h2["Mcp-Session-Id"] = sid
		rec2 := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":2,"method":"bogus/method"}`), h2)
		env2 := decodeEnvelope(t, rec2.Body.Bytes())
		if rec2.Code != http.StatusOK || env2.Error == nil || env2.Error.Code != -32601 {
			t.Fatalf("legacy unknown method = %d %s, want 200 -32601", rec2.Code, rec2.Body.String())
		}
	}

	// Unsupported protocol version: header -> -32022 MC_PRO101 supported/requested.
	{
		h := e.auth("ai_1")
		h["MCP-Protocol-Version"] = "2099-01-01"
		h["Mcp-Method"] = "tools/list"
		rec := e.do(http.MethodPost, "/mcp", modernBody(1, "tools/list", nil, nil), h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32022 || env.Error.Data["suzume_code"] != "MC_PRO101" {
			t.Fatalf("unsupported header version = %d %s", rec.Code, rec.Body.String())
		}
		if env.Error.Data["requested"] != "2099-01-01" {
			t.Errorf("requested = %v", env.Error.Data["requested"])
		}
		sup, _ := env.Error.Data["supported"].([]any)
		gotSup := make([]string, 0, len(sup))
		for _, x := range sup {
			gotSup = append(gotSup, x.(string))
		}
		for _, want := range append([]string{ModernVersion}, LegacyVersions...) {
			if !containsString(gotSup, want) {
				t.Errorf("supported %v missing %s", gotSup, want)
			}
		}
	}
	{
		// Unsupported version in modern _meta.protocolVersion.
		h := e.auth("ai_1")
		h["MCP-Protocol-Version"] = ModernVersion
		h["Mcp-Method"] = "tools/list"
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"protocolVersion":"2099-01-01"}}}`)
		rec := e.do(http.MethodPost, "/mcp", body, h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32022 || env.Error.Data["suzume_code"] != "MC_PRO101" {
			t.Fatalf("unsupported _meta version = %d %s", rec.Code, rec.Body.String())
		}
	}

	// Header/body mismatches: -32020 MC_PRO102.
	{
		// Mcp-Method mismatch.
		h := e.auth("ai_1")
		h["MCP-Protocol-Version"] = ModernVersion
		h["Mcp-Method"] = "tools/list"
		h["Mcp-Name"] = "whoami"
		body := modernBody(1, "tools/call", map[string]any{"name": "whoami", "arguments": map[string]any{}}, nil)
		rec := e.do(http.MethodPost, "/mcp", body, h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32020 || env.Error.Data["suzume_code"] != "MC_PRO102" {
			t.Fatalf("Mcp-Method mismatch = %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		// Missing Mcp-Name for tools/call.
		h := e.auth("ai_1")
		h["MCP-Protocol-Version"] = ModernVersion
		h["Mcp-Method"] = "tools/call"
		body := modernBody(1, "tools/call", map[string]any{"name": "whoami", "arguments": map[string]any{}}, nil)
		rec := e.do(http.MethodPost, "/mcp", body, h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32020 || env.Error.Data["suzume_code"] != "MC_PRO102" {
			t.Fatalf("missing Mcp-Name = %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		// Missing MCP-Protocol-Version header (no session) -> default modern -> -32020.
		h := e.auth("ai_1")
		h["Mcp-Method"] = "tools/list"
		rec := e.do(http.MethodPost, "/mcp", modernBody(1, "tools/list", nil, nil), h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32020 || env.Error.Data["suzume_code"] != "MC_PRO102" {
			t.Fatalf("missing version header = %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		// Missing _meta.protocolVersion.
		h := e.auth("ai_1")
		h["MCP-Protocol-Version"] = ModernVersion
		h["Mcp-Method"] = "tools/list"
		rec := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`), h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32020 || env.Error.Data["suzume_code"] != "MC_PRO102" {
			t.Fatalf("missing _meta protocolVersion = %d %s", rec.Code, rec.Body.String())
		}
	}

	// Parse error -32700 and invalid request -32600.
	{
		rec := e.do(http.MethodPost, "/mcp", []byte("{"), e.auth("ai_1"))
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32700 {
			t.Fatalf("parse error = %d %s", rec.Code, rec.Body.String())
		}
		rec = e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"1.0","id":1,"method":"ping"}`), e.auth("ai_1"))
		env = decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32600 {
			t.Fatalf("invalid request = %d %s", rec.Code, rec.Body.String())
		}
	}

	// Legacy session not found: MC_PRO301 only in Legacy.
	{
		h := e.auth("ai_1")
		h["Mcp-Session-Id"] = "mcp_sess_unknown"
		rec := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), h)
		env := decodeEnvelope(t, rec.Body.Bytes())
		if rec.Code != http.StatusNotFound || env.Error == nil || env.Error.Data["suzume_code"] != "MC_PRO301" {
			t.Fatalf("unknown legacy session = %d %s", rec.Code, rec.Body.String())
		}
	}

	// Modern never emits MC_PRO301 (modern calls with a bogus session header
	// still succeed statelessly; modern DELETE answers 405 SV_REQ302).
	{
		h := e.auth("ai_1")
		for k, v := range modernHeaders("tools/list", "") {
			h[k] = v
		}
		h["Mcp-Session-Id"] = "mcp_sess_unknown"
		rec := e.do(http.MethodPost, "/mcp", modernBody(1, "tools/list", nil, nil), h)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "MC_PRO301") {
			t.Fatalf("modern with bogus session id = %d %s", rec.Code, rec.Body.String())
		}
		rec = e.do(http.MethodDelete, "/mcp", nil, h)
		if rec.Code != http.StatusMethodNotAllowed || strings.Contains(rec.Body.String(), "MC_PRO301") {
			t.Fatalf("modern DELETE = %d %s, want 405 without MC_PRO301", rec.Code, rec.Body.String())
		}
	}
}

func TestToolsCallErrorsCapabilityAndAIFlag(t *testing.T) {
	// Unknown tool: -32602 MC_TOL301 (HTTP 200).
	e := newMCPEnv(t)
	rec, env := e.modernCall("ai_1", "no_such_tool", map[string]any{}, nil)
	if rec.Code != http.StatusOK || env.Error == nil || env.Error.Code != -32602 || env.Error.Data["suzume_code"] != "MC_TOL301" {
		t.Fatalf("unknown tool = %d %s", rec.Code, rec.Body.String())
	}
	// Missing required argument: -32602 MC_TOL101 (HTTP 200).
	rec, env = e.modernCall("ai_1", "file_read", map[string]any{}, nil)
	if rec.Code != http.StatusOK || env.Error == nil || env.Error.Code != -32602 || env.Error.Data["suzume_code"] != "MC_TOL101" {
		t.Fatalf("missing arg = %d %s", rec.Code, rec.Body.String())
	}
	// fps out of range 0, -1, 11: MC_TOL101.
	for _, fps := range []int{0, -1, 11} {
		rec, env = e.modernCall("ai_1", "screenshot", map[string]any{
			"node_id": e.nodeID, "live": true, "fps": fps,
		}, nil)
		if rec.Code != http.StatusOK || env.Error == nil || env.Error.Code != -32602 || env.Error.Data["suzume_code"] != "MC_TOL101" {
			t.Fatalf("fps=%d = %d %s, want -32602 MC_TOL101", fps, rec.Code, rec.Body.String())
		}
	}

	// ai_* hidden and unknown while disabled.
	rec, env = e.modernCall("ai_1", "ai_task", map[string]any{"prompt": "x"}, nil)
	if rec.Code != http.StatusOK || env.Error == nil || env.Error.Data["suzume_code"] != "MC_TOL301" {
		t.Fatalf("ai_task disabled = %d %s", rec.Code, rec.Body.String())
	}

	// ai_tools_enabled=true: ai_task requires the sampling client capability.
	e2 := newMCPEnv(t, withAIToolsEnabled)
	rec, env = e2.modernCall("ai_1", "ai_task", map[string]any{"prompt": "x"}, nil)
	if rec.Code != http.StatusBadRequest || env.Error == nil || env.Error.Code != -32021 || env.Error.Data["suzume_code"] != "MC_PRO103" {
		t.Fatalf("ai_task without capability = %d %s", rec.Code, rec.Body.String())
	}
	caps, _ := env.Error.Data["requiredCapabilities"].([]any)
	if len(caps) != 1 || caps[0] != "sampling" {
		t.Fatalf("requiredCapabilities = %v, want [sampling]", env.Error.Data["requiredCapabilities"])
	}
	rec, env = e2.modernCall("ai_1", "ai_task", map[string]any{"prompt": "x"}, map[string]any{"sampling": map[string]any{}})
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("ai_task with capability = %d %s", rec.Code, rec.Body.String())
	}
	if code := toolErrorCode(t, env); code != "SV_SYS901" {
		t.Fatalf("ai_task error code = %s, want SV_SYS901 (provider unavailable)", code)
	}

	// Runtime toggle through the Console features document is audited.
	feat, ee := e.core.GetFeatures(e.ctx)
	if ee != nil {
		t.Fatalf("GetFeatures: %v", ee)
	}
	body := []byte(`{"experimental_features":{},"mcp":{"ai_tools_enabled":true,"static_bearer_enabled":true}}`)
	if _, ee = e.core.PutFeatures(e.ctx, coreActor("owner_1"), feat.ETag, body); ee != nil {
		t.Fatalf("PutFeatures(enable): %v", ee)
	}
	_, names := e.toolsListNames("ai_1")
	if !containsString(names, "ai_task") {
		t.Fatalf("ai_task not exposed after runtime feature enable")
	}
	foundAudit := false
	for _, row := range e.auditLogs() {
		if row.Action == "mcp.ai_tools.updated" && strings.Contains(row.DetailJSON, `"ai_tools_enabled":true`) {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("enabling ai_* tools was not audited as mcp.ai_tools.updated")
	}
	feat2, _ := e.core.GetFeatures(e.ctx)
	bodyOff := []byte(`{"experimental_features":{},"mcp":{"ai_tools_enabled":false,"static_bearer_enabled":true}}`)
	if _, ee = e.core.PutFeatures(e.ctx, coreActor("owner_1"), feat2.ETag, bodyOff); ee != nil {
		t.Fatalf("PutFeatures(disable): %v", ee)
	}
	_, names = e.toolsListNames("ai_1")
	if containsString(names, "ai_task") {
		t.Fatalf("ai_task still exposed after runtime feature disable")
	}
}

func (e *mcpEnv) toolsListNames(tokenKey string) (*httptest.ResponseRecorder, []string) {
	e.t.Helper()
	rec, env := e.modernToolsList(tokenKey)
	var result struct {
		Tools []WireTool `json:"tools"`
	}
	_ = json.Unmarshal(env.Result, &result)
	names := make([]string, 0, len(result.Tools))
	for _, tl := range result.Tools {
		names = append(names, tl.Name)
	}
	return rec, names
}

func TestAuthenticationTransportErrors(t *testing.T) {
	e := newMCPEnv(t)
	// Missing token: 401 SV_OAU201 + WWW-Authenticate with resource_metadata.
	rec := e.do(http.MethodPost, "/mcp", modernBody(1, "tools/list", nil, nil), map[string]string{"MCP-Protocol-Version": ModernVersion, "Mcp-Method": "tools/list"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token = %d %s", rec.Code, rec.Body.String())
	}
	var errBody struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
	if errBody.Code != "SV_OAU201" {
		t.Errorf("missing token code = %s, want SV_OAU201", errBody.Code)
	}
	wa := rec.Header().Get("WWW-Authenticate")
	if !strings.Contains(wa, `resource_metadata="https://suzume.example/.well-known/oauth-protected-resource/mcp"`) {
		t.Errorf("WWW-Authenticate = %q, want resource_metadata for /mcp", wa)
	}
	if strings.Contains(rec.Body.String(), `"jsonrpc"`) {
		t.Fatal("transport error must not be a JSON-RPC error object")
	}

	// aud=api token on /mcp: 403 SV_AUT202 + resource_metadata challenge.
	h := e.auth("api_aud")
	for k, v := range modernHeaders("tools/list", "") {
		h[k] = v
	}
	rec = e.do(http.MethodPost, "/mcp", modernBody(1, "tools/list", nil, nil), h)
	_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
	if rec.Code != http.StatusForbidden || errBody.Code != "SV_AUT202" {
		t.Fatalf("aud=api token = %d %s, want 403 SV_AUT202", rec.Code, rec.Body.String())
	}
	if wa := rec.Header().Get("WWW-Authenticate"); !strings.Contains(wa, "resource_metadata=") {
		t.Errorf("403 WWW-Authenticate = %q, want resource_metadata", wa)
	}

	// OAuth access token aud=mcp works; OAuth access token aud=api is 403 SV_AUT202.
	rec, envList := e.modernToolsList("ai_1_access_mcp")
	if rec.Code != http.StatusOK || envList.Error != nil {
		t.Fatalf("OAuth access token aud=mcp = %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = e.modernToolsList("ai_1_access_api")
	_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
	if rec.Code != http.StatusForbidden || errBody.Code != "SV_AUT202" {
		t.Fatalf("OAuth access token aud=api = %d %s, want 403 SV_AUT202", rec.Code, rec.Body.String())
	}

	// static_bearer_enabled=false: 403 SV_AUT204.
	e2 := newMCPEnv(t, withStaticBearerDisabled)
	rec, _ = e2.modernToolsList("ai_1")
	_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
	if rec.Code != http.StatusForbidden || errBody.Code != "SV_AUT204" {
		t.Fatalf("static bearer disabled = %d %s, want 403 SV_AUT204", rec.Code, rec.Body.String())
	}
	if wa := rec.Header().Get("WWW-Authenticate"); !strings.Contains(wa, "resource_metadata=") {
		t.Errorf("SV_AUT204 WWW-Authenticate = %q, want resource_metadata", wa)
	}

	// GET /mcp without token: 401 + WWW-Authenticate resource_metadata.
	rec = e.do(http.MethodGet, "/mcp", nil, nil)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("GET /mcp without token = %d %v", rec.Code, rec.Header())
	}
}

func TestSSEStreamAndDeleteLegacy(t *testing.T) {
	e := newMCPEnv(t)

	// GET /mcp SSE stream.
	srv := httptest.NewServer(e.router)
	defer srv.Close()
	{
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+e.tokens["ai_1"])
		req.Header.Set("MCP-Protocol-Version", ModernVersion)
		req.Header.Set("Accept", "text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /mcp: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("SSE response = %d %v", resp.StatusCode, resp.Header)
		}
		line, rerr := bufio.NewReader(resp.Body).ReadString('\n')
		if rerr != nil && line == "" {
			t.Fatalf("SSE read: %v", rerr)
		}
		if !strings.HasPrefix(line, ": connected") {
			t.Fatalf("first SSE line = %q", line)
		}
		cancel()
	}
	{
		// GET with an unknown Legacy session is MC_PRO301 (Legacy only).
		h := e.auth("ai_1")
		h["Mcp-Session-Id"] = "mcp_sess_unknown"
		rec := e.do(http.MethodGet, "/mcp", nil, h)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "MC_PRO301") {
			t.Fatalf("GET unknown legacy session = %d %s", rec.Code, rec.Body.String())
		}
	}

	// DELETE /mcp terminates a Legacy session.
	recInit := e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}`), e.auth("ai_1"))
	sid := recInit.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("no session id")
	}
	h := e.auth("ai_1")
	h["Mcp-Session-Id"] = sid
	rec := e.do(http.MethodDelete, "/mcp", nil, h)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"terminated":true`) {
		t.Fatalf("DELETE legacy = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), h)
	env := decodeEnvelope(t, rec.Body.Bytes())
	if rec.Code != http.StatusNotFound || env.Error == nil || env.Error.Data["suzume_code"] != "MC_PRO301" {
		t.Fatalf("POST after DELETE = %d %s, want 404 MC_PRO301", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/mcp", nil, h)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "MC_PRO301") {
		t.Fatalf("second DELETE = %d %s, want 404 MC_PRO301", rec.Code, rec.Body.String())
	}
}

func TestExperimentalDevToolExposure(t *testing.T) {
	e := newMCPEnv(t)
	_, names := e.toolsListNames("ai_1")
	if containsString(names, "dev_acme_echo") {
		t.Fatalf("dev_acme_echo exposed before experimental_features[dev.acme.echo]=true")
	}
	feat, ee := e.core.GetFeatures(e.ctx)
	if ee != nil {
		t.Fatalf("GetFeatures: %v", ee)
	}
	body := []byte(`{"experimental_features":{"dev.acme.echo":true},"mcp":{"ai_tools_enabled":false,"static_bearer_enabled":true}}`)
	if _, ee = e.core.PutFeatures(e.ctx, coreActor("owner_1"), feat.ETag, body); ee != nil {
		t.Fatalf("PutFeatures: %v", ee)
	}
	_, names = e.toolsListNames("ai_1")
	if !containsString(names, "dev_acme_echo") {
		t.Fatalf("dev_acme_echo not exposed after experimental_features[dev.acme.echo]=true")
	}
	// Calling the dev_ tool dispatches to node_call for the originating dev.* op
	// (pending approval -> same authz denial as node_call).
	rec, env := e.modernCall("ai_1", "dev_acme_echo", map[string]any{"node_id": e.nodeID, "args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("dev_acme_echo call = %d %s", rec.Code, rec.Body.String())
	}
	if code := toolErrorCode(t, env); code != "SV_AUT201" {
		t.Fatalf("dev_acme_echo pending op code = %s, want SV_AUT201", code)
	}
}
