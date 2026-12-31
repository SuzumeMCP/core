package errors

import (
	"encoding/json"
	"fmt"
)

// Standard JSON-RPC 2.0 / MCP 2026-07-28 error codes used by the /mcp
// endpoint. Suzume codes are never used as numeric JSON-RPC codes (the MCP
// 2026-07-28 specification reserves -32020..-32099): the Suzume code is carried
// in error.data.suzume_code.
const (
	JSONRPCParseError                      = -32700
	JSONRPCInvalidRequest                  = -32600
	JSONRPCMethodNotFound                  = -32601
	JSONRPCInvalidParams                   = -32602
	JSONRPCInternalError                   = -32603
	JSONRPCHeaderMismatch                  = -32020
	JSONRPCMissingRequiredClientCapability = -32021
	JSONRPCUnsupportedProtocolVersion      = -32022
	// JSONRPCResourceNotFoundLegacy (-32002) is the legacy 2025-11-25 and
	// earlier ResourceNotFound code. It is reserved and never emitted; new
	// code uses -32602 (MC_TOL301).
	JSONRPCResourceNotFoundLegacy = -32002
	// JSONRPCURLElicitationRequiredLegacy (-32042) is legacy 2025-11-25 only.
	// It is never emitted (input_required resultType is used instead).
	JSONRPCURLElicitationRequiredLegacy = -32042
)

// CodeMCPSessionNotFound is MC_PRO301 MCP_SESSION_NOT_FOUND, emitted only in
// Legacy compatibility mode (stateful 2025-11-25 and earlier). Stateless
// 2026-07-28 never emits it.
const CodeMCPSessionNotFound = "MC_PRO301"

// JSONRPCMapping is one row of the MCP protocol-layer error table: a Suzume
// code carried as a JSON-RPC error with the given standard code and name.
type JSONRPCMapping struct {
	SuzumeCode string
	Code       int
	Name       string
}

// mcpJSONRPCMappings is the complete 5-row mapping table from
// docs/suzumemcp-errors-draft.md ("MCP 標準エラーとの対応規則"):
//
//	MC_PRO101 → -32022 (UnsupportedProtocolVersion; data.supported/requested)
//	MC_PRO102 → -32020 (HeaderMismatch)
//	MC_PRO103 → -32021 (MissingRequiredClientCapability; data.requiredCapabilities)
//	MC_TOL101 → -32602 (InvalidParams)
//	MC_TOL301 → -32602 (InvalidParams)
//
// MC_PRO301 is not in this table: it is Legacy-only (see legacyOnlyMCPCodes).
// MC_TOL401, MC_TOL901, all NP_* and all SV_* are tool-execution failures and
// are normalized to result.isError: true (see ToolErrorResult), never to a
// JSON-RPC error.
var mcpJSONRPCMappings = [...]JSONRPCMapping{
	{SuzumeCode: "MC_PRO101", Code: JSONRPCUnsupportedProtocolVersion, Name: "UnsupportedProtocolVersion"},
	{SuzumeCode: "MC_PRO102", Code: JSONRPCHeaderMismatch, Name: "HeaderMismatch"},
	{SuzumeCode: "MC_PRO103", Code: JSONRPCMissingRequiredClientCapability, Name: "MissingRequiredClientCapability"},
	{SuzumeCode: "MC_TOL101", Code: JSONRPCInvalidParams, Name: "InvalidParams"},
	{SuzumeCode: "MC_TOL301", Code: JSONRPCInvalidParams, Name: "InvalidParams"},
}

// MCPJSONRPCMappings returns a copy of the 5-row MCP JSON-RPC mapping table.
func MCPJSONRPCMappings() []JSONRPCMapping {
	return append([]JSONRPCMapping(nil), mcpJSONRPCMappings[:]...)
}

// JSONRPCErrorCode returns the standard JSON-RPC error code for a Suzume code
// carried as a JSON-RPC error. The second result is false for codes that are
// never carried as a JSON-RPC error (all NP_*, all SV_*, MC_TOL401, MC_TOL901,
// MC_PRO301 and unknown codes).
func JSONRPCErrorCode(code string) (int, bool) {
	for _, m := range mcpJSONRPCMappings {
		if m.SuzumeCode == code {
			return m.Code, true
		}
	}
	return 0, false
}

// JSONRPCError is the JSON-RPC 2.0 error object. Data carries the Suzume code
// (data.suzume_code) plus the flattened common error JSON, and may be extended
// by the caller with data.supported / data.requested / data.requiredCapabilities.
type JSONRPCError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// JSONRPCErrorFor builds the JSON-RPC error object for a protocol-layer MCP
// error. The second result is false when e.Code is not one of the five mapped
// codes (use ToolErrorResult for tool-execution failures).
func JSONRPCErrorFor(e *Error) (JSONRPCError, bool) {
	if e == nil {
		return JSONRPCError{}, false
	}
	for _, m := range mcpJSONRPCMappings {
		if m.SuzumeCode != e.Code {
			continue
		}
		data := map[string]any{"suzume_code": e.Code}
		if raw, err := json.Marshal(e); err == nil {
			var common map[string]any
			if err := json.Unmarshal(raw, &common); err == nil {
				for k, v := range common {
					data[k] = v
				}
				data["suzume_code"] = e.Code
			}
		}
		return JSONRPCError{Code: m.Code, Message: m.Name, Data: data}, true
	}
	return JSONRPCError{}, false
}

// legacyOnlyMCPCodes lists MCP codes that are emitted only in Legacy
// compatibility mode, with the reason recorded in the mapping table.
var legacyOnlyMCPCodes = map[string]string{
	CodeMCPSessionNotFound: "Legacy compatibility mode only (stateful 2025-11-25 and earlier); never emitted on stateless 2026-07-28",
}

// IsLegacyOnlyMCPCode reports whether code may be emitted only in Legacy
// compatibility mode (MC_PRO301).
func IsLegacyOnlyMCPCode(code string) bool {
	_, ok := legacyOnlyMCPCodes[code]
	return ok
}

// LegacyOnlyMCPReason returns the mapping-table note for a Legacy-only MCP
// code.
func LegacyOnlyMCPReason(code string) (string, bool) {
	note, ok := legacyOnlyMCPCodes[code]
	return note, ok
}

// MCPContent is one element of an MCP tools/call result content array.
type MCPContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// MCPToolResult is an MCP tools/call result in the result.isError form: HTTP
// 200 with IsError true and the common error JSON string in Content[0].Text.
type MCPToolResult struct {
	Content []MCPContent `json:"content"`
	IsError bool         `json:"isError"`
}

// ToolErrorResult normalizes any error into the MCP `result.isError: true`
// form (HTTP 200, content[0].text = common error JSON string). This is the
// single normalization rule for every tools/call execution failure: all 55
// NP_* codes (regardless of SNP scope http/both/result), all SV_* codes,
// MC_TOL401 and MC_TOL901. NP_* is never put into a JSON-RPC error object.
//
// A nil e is normalized from SV_SYS902 INTERNAL_ERROR so the result is always
// well-formed.
func ToolErrorResult(e *Error) *MCPToolResult {
	if e == nil {
		e = New("SV_SYS902")
	}
	text, err := json.Marshal(e)
	if err != nil {
		// *Error marshals strings, ints and bools only; keep a valid JSON
		// fallback just in case.
		text = []byte(fmt.Sprintf(`{"code":%q,"name":%q}`, e.Code, e.Name))
	}
	return &MCPToolResult{
		Content: []MCPContent{{Type: "text", Text: string(text)}},
		IsError: true,
	}
}

// ToolResult normalizes e into the MCP result.isError: true form. It is
// shorthand for ToolErrorResult(e) and returns nil for a nil receiver.
func (e *Error) ToolResult() *MCPToolResult {
	if e == nil {
		return nil
	}
	return ToolErrorResult(e)
}
