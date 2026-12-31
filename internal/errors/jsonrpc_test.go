package errors

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPJSONRPCMappingTable(t *testing.T) {
	mappings := MCPJSONRPCMappings()
	if len(mappings) != 5 {
		t.Fatalf("MCP JSON-RPC mapping table has %d rows, want 5", len(mappings))
	}
	want := map[string]struct {
		code int
		name string
	}{
		"MC_PRO101": {JSONRPCUnsupportedProtocolVersion, "UnsupportedProtocolVersion"},
		"MC_PRO102": {JSONRPCHeaderMismatch, "HeaderMismatch"},
		"MC_PRO103": {JSONRPCMissingRequiredClientCapability, "MissingRequiredClientCapability"},
		"MC_TOL301": {JSONRPCInvalidParams, "InvalidParams"},
		"MC_TOL101": {JSONRPCInvalidParams, "InvalidParams"},
	}
	if JSONRPCUnsupportedProtocolVersion != -32022 || JSONRPCHeaderMismatch != -32020 ||
		JSONRPCMissingRequiredClientCapability != -32021 || JSONRPCInvalidParams != -32602 {
		t.Errorf("JSON-RPC constants wrong: -32022=%d -32020=%d -32021=%d -32602=%d",
			JSONRPCUnsupportedProtocolVersion, JSONRPCHeaderMismatch,
			JSONRPCMissingRequiredClientCapability, JSONRPCInvalidParams)
	}
	seen := map[string]bool{}
	for _, m := range mappings {
		w, ok := want[m.SuzumeCode]
		if !ok {
			t.Errorf("unexpected mapping row %+v", m)
			continue
		}
		seen[m.SuzumeCode] = true
		if m.Code != w.code || m.Name != w.name {
			t.Errorf("%s maps to %d/%s, want %d/%s", m.SuzumeCode, m.Code, m.Name, w.code, w.name)
		}
		gotCode, ok := JSONRPCErrorCode(m.SuzumeCode)
		if !ok || gotCode != w.code {
			t.Errorf("JSONRPCErrorCode(%s) = %d, %v; want %d, true", m.SuzumeCode, gotCode, ok, w.code)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("mapping table covers %v, want %v", seen, want)
	}

	// Codes carried as HTTP transport errors / result.isError are never mapped.
	notMapped := []string{"MC_PRO301", "MC_TOL401", "MC_TOL901", "SV_OAU202", "SV_AUT201", "SV_REQ402", "CO_CFG101", "NP_AUT205", "NP_TRN101", "NP_JOB502", "", "MC_NOPE999"}
	for _, e := range CatalogEntries() {
		if e.Namespace == "NP" || e.Namespace == "SV" {
			if _, ok := JSONRPCErrorCode(e.Code); ok {
				t.Errorf("%s must not be mapped to a JSON-RPC error code", e.Code)
			}
		}
	}
	for _, code := range notMapped {
		if got, ok := JSONRPCErrorCode(code); ok {
			t.Errorf("JSONRPCErrorCode(%q) = %d, true; want false", code, got)
		}
	}

	// MC_PRO301 is Legacy-only and annotated with that reason.
	if !IsLegacyOnlyMCPCode("MC_PRO301") || IsLegacyOnlyMCPCode("MC_PRO101") {
		t.Error("Legacy-only set must contain exactly MC_PRO301")
	}
	if reason, ok := LegacyOnlyMCPReason("MC_PRO301"); !ok || !strings.Contains(strings.ToLower(reason), "legacy") {
		t.Errorf("LegacyOnlyMCPReason(MC_PRO301) = %q, %v", reason, ok)
	}
	if _, ok := LegacyOnlyMCPReason("MC_PRO101"); ok {
		t.Error("MC_PRO101 must not be legacy-only")
	}
}

func TestJSONRPCErrorFor(t *testing.T) {
	e := New("MC_PRO101")
	obj, ok := JSONRPCErrorFor(e)
	if !ok {
		t.Fatal("JSONRPCErrorFor(MC_PRO101) = false")
	}
	if obj.Code != -32022 || obj.Message != "UnsupportedProtocolVersion" {
		t.Errorf("object = %+v", obj)
	}
	if obj.Data["suzume_code"] != "MC_PRO101" {
		t.Errorf("data.suzume_code = %v", obj.Data["suzume_code"])
	}
	if obj.Data["code"] != "MC_PRO101" || obj.Data["name"] != "UNSUPPORTED_MCP_VERSION" ||
		obj.Data["layer"] != "protocol" || obj.Data["http_status"] != float64(400) || obj.Data["retryable"] != false {
		t.Errorf("data common error JSON = %v", obj.Data)
	}

	for _, code := range []string{"MC_PRO102", "MC_PRO103", "MC_TOL101", "MC_TOL301"} {
		obj, ok := JSONRPCErrorFor(New(code))
		if !ok {
			t.Errorf("JSONRPCErrorFor(%s) = false", code)
			continue
		}
		if want, _ := JSONRPCErrorCode(code); obj.Code != want {
			t.Errorf("%s → %d, want %d", code, obj.Code, want)
		}
	}

	// Not JSON-RPC errors: NP_*, SV_*, MC_TOL401, MC_TOL901, MC_PRO301.
	for _, code := range []string{"NP_TRN101", "NP_AUT205", "SV_OAU202", "SV_SYS902", "MC_TOL401", "MC_TOL901", "MC_PRO301"} {
		if obj, ok := JSONRPCErrorFor(New(code)); ok {
			t.Errorf("JSONRPCErrorFor(%s) = %+v, true; want false", code, obj)
		}
	}
	if _, ok := JSONRPCErrorFor(nil); ok {
		t.Error("JSONRPCErrorFor(nil) = true")
	}

	// The JSON-RPC error serializes with code/message/data.
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"code", "message", "data"} {
		if _, ok := m[key]; !ok {
			t.Errorf("JSON-RPC error missing %q: %s", key, b)
		}
	}
}

func TestToolErrorResultNormalization(t *testing.T) {
	codes := []string{
		"NP_TRN103", "NP_AUT205", "NP_JOB502", "NP_OPS718", "NP_DAT605", // NP: both/http/result scopes
		"SV_OAU202", "SV_AUT201", "SV_SYS902",
		"MC_TOL401", "MC_TOL901",
	}
	for _, code := range codes {
		e := New(code)
		if code == "NP_AUT205" {
			e = e.WithLayer(ResolveNPForbiddenLayer("disabled"))
		}
		res := ToolErrorResult(e)
		if res == nil || !res.IsError {
			t.Errorf("%s: result = %+v, want isError true", code, res)
			continue
		}
		if len(res.Content) != 1 || res.Content[0].Type != "text" {
			t.Errorf("%s: content = %+v", code, res.Content)
			continue
		}
		var inner Error
		if err := json.Unmarshal([]byte(res.Content[0].Text), &inner); err != nil {
			t.Errorf("%s: content text is not common error JSON: %v (%q)", code, err, res.Content[0].Text)
			continue
		}
		if inner.Code != e.Code || inner.Name != e.Name || inner.Layer != e.Layer ||
			inner.HTTPStatus != e.HTTPStatus || inner.Retryable != e.Retryable {
			t.Errorf("%s: content text = %+v, want %+v", code, inner, *e)
		}
		// JSON shape of the result: {"content":[{"type":"text","text":"..."}],"isError":true}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("%s marshal result: %v", code, err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s unmarshal result: %v", code, err)
		}
		if m["isError"] != true {
			t.Errorf("%s JSON isError = %v", code, m["isError"])
		}
		if _, ok := m["code"]; ok {
			t.Errorf("%s: result must not look like a JSON-RPC error object: %s", code, raw)
		}
		if strings.Contains(res.Content[0].Text, "suzume_code") {
			t.Errorf("%s: result.isError text must be the common error JSON, not JSON-RPC error data", code)
		}
		// Shorthand method agrees.
		if got := e.ToolResult(); got == nil || got.IsError != true || got.Content[0].Text != res.Content[0].Text {
			t.Errorf("%s: ToolResult() disagrees with ToolErrorResult()", code)
		}
	}

	// nil error → SV_SYS902 fallback, still well-formed.
	nilRes := ToolErrorResult(nil)
	if nilRes == nil || !nilRes.IsError || len(nilRes.Content) != 1 {
		t.Fatalf("ToolErrorResult(nil) = %+v", nilRes)
	}
	var inner Error
	if err := json.Unmarshal([]byte(nilRes.Content[0].Text), &inner); err != nil || inner.Code != "SV_SYS902" {
		t.Errorf("nil fallback text = %q (%v)", nilRes.Content[0].Text, err)
	}
	var nilErr *Error
	if nilErr.ToolResult() != nil {
		t.Error("nil *Error.ToolResult() must return nil")
	}
}
