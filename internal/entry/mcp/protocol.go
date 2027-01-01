package mcpentry

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// Protocol versions supported by the MCP Profile (PR-16).
const (
	// ModernVersion is the primary stateless protocol revision (2026-07-28).
	ModernVersion = "2026-07-28"
)

// LegacyVersions are the supported stateful compatibility revisions, newest
// first. A Legacy initialize that requests an unsupported version negotiates
// down to LegacyVersions[0] (2025-11-25).
var LegacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

// SupportedVersions is the full supported list reported in
// error.data.supported for MC_PRO101 (-32022).
func SupportedVersions() []string {
	out := make([]string, 0, len(LegacyVersions)+1)
	out = append(out, ModernVersion)
	out = append(out, LegacyVersions...)
	return out
}

func isLegacyVersion(v string) bool {
	for _, x := range LegacyVersions {
		if x == v {
			return true
		}
	}
	return false
}

func isSupportedVersion(v string) bool {
	if v == ModernVersion {
		return true
	}
	return isLegacyVersion(v)
}

// rpcResponse is one JSON-RPC 2.0 response object.
type rpcResponse struct {
	JSONRPC string               `json:"jsonrpc"`
	ID      json.RawMessage      `json:"id"`
	Result  any                  `json:"result,omitempty"`
	Error   *errors.JSONRPCError `json:"error,omitempty"`
}

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

// writeRPCResult writes a JSON-RPC success response with HTTP 200.
func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	httpapi.WriteJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: idOrNull(id), Result: result})
}

// writeRPCError writes a JSON-RPC error response with the given HTTP status.
func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, obj errors.JSONRPCError) {
	httpapi.WriteJSON(w, status, rpcResponse{JSONRPC: "2.0", ID: idOrNull(id), Error: &obj})
}

// plainRPCError builds a JSON-RPC error without a Suzume code (-32700,
// -32600, -32601, -32603).
func plainRPCError(code int, message string) errors.JSONRPCError {
	return errors.JSONRPCError{Code: code, Message: message}
}

// suzumeRPCError builds a JSON-RPC error for a Suzume protocol-layer code.
// The standard numeric code comes from the errors package mapping table
// (MC_PRO101/102/103, MC_TOL101/301); data carries suzume_code plus the common
// error JSON and any extra members (supported/requested/requiredCapabilities).
func suzumeRPCError(e *errors.Error, extra map[string]any) errors.JSONRPCError {
	obj, ok := errors.JSONRPCErrorFor(e)
	if !ok {
		// Unmapped Suzume codes are only MC_PRO301 (Legacy-only session not
		// found) and use InvalidRequest as the standard carrier.
		obj = errors.JSONRPCError{Code: errors.JSONRPCInvalidRequest, Message: "InvalidRequest"}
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
		obj.Data = data
	}
	if obj.Data == nil {
		obj.Data = map[string]any{}
	}
	for k, v := range extra {
		obj.Data[k] = v
	}
	return obj
}

// protocolErrorStatus returns the HTTP status of a protocol-layer JSON-RPC
// error per docs/suzumemcp-errors-draft.md:
//
//	-32700/400, -32600/400, -32601 404 modern / 200 Legacy, -32602/200,
//	-32603/500, -32020/400, -32021/400, -32022/400.
func protocolErrorStatus(code int, modern bool) int {
	switch code {
	case errors.JSONRPCParseError:
		return http.StatusBadRequest
	case errors.JSONRPCInvalidRequest:
		return http.StatusBadRequest
	case errors.JSONRPCMethodNotFound:
		if modern {
			return http.StatusNotFound
		}
		return http.StatusOK
	case errors.JSONRPCInvalidParams:
		return http.StatusOK
	case errors.JSONRPCInternalError:
		return http.StatusInternalServerError
	case errors.JSONRPCHeaderMismatch, errors.JSONRPCMissingRequiredClientCapability, errors.JSONRPCUnsupportedProtocolVersion:
		return http.StatusBadRequest
	}
	return http.StatusBadRequest
}

// ---------------------------------------------------------------- schema validation

var (
	schemaPatternMu    sync.RWMutex
	schemaPatternCache = map[string]*regexp.Regexp{}
)

func compilePattern(p string) *regexp.Regexp {
	schemaPatternMu.RLock()
	re, ok := schemaPatternCache[p]
	schemaPatternMu.RUnlock()
	if ok {
		return re
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil
	}
	schemaPatternMu.Lock()
	schemaPatternCache[p] = re
	schemaPatternMu.Unlock()
	return re
}

// validateArguments validates args against the tool InputSchema. It supports
// the JSON Schema subset used by the registry: type, properties, required,
// additionalProperties, items, enum, const, minimum, maximum, minLength,
// maxLength, pattern, minItems, maxItems, anyOf, oneOf and allOf. It returns
// the first violation as a short detail string ("" means valid).
func validateArguments(schema map[string]any, args map[string]any) string {
	return validateValue(schema, args, "arguments")
}

func validateValue(schema any, v any, path string) string {
	s, ok := schema.(map[string]any)
	if !ok || s == nil {
		return ""
	}
	if al, ok := s["allOf"].([]any); ok {
		for _, sub := range al {
			if msg := validateValue(sub, v, path); msg != "" {
				return msg
			}
		}
	}
	if anyOf, ok := s["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			if validateValue(sub, v, path) == "" {
				matched = true
				break
			}
		}
		if !matched {
			return path + ": does not match any allowed argument shape"
		}
	}
	if oneOf, ok := s["oneOf"].([]any); ok {
		n := 0
		for _, sub := range oneOf {
			if validateValue(sub, v, path) == "" {
				n++
			}
		}
		if n != 1 {
			return path + ": must match exactly one allowed argument shape"
		}
	}
	if c, ok := s["const"]; ok {
		if !jsonEqual(c, v) {
			return path + ": must equal the allowed constant"
		}
	}
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if jsonEqual(e, v) {
				found = true
				break
			}
		}
		if !found {
			return path + ": must be one of the allowed values"
		}
	}
	if t, ok := s["type"]; ok {
		if !matchesType(t, v) {
			return path + ": has the wrong type"
		}
	}
	// object keywords
	if props, ok := s["properties"].(map[string]any); ok || s["type"] == "object" {
		if m, isObj := v.(map[string]any); isObj {
			if req, ok := s["required"].([]any); ok {
				for _, r := range req {
					name, _ := r.(string)
					if _, present := m[name]; !present {
						return path + "." + name + ": is required"
					}
				}
			}
			if req, ok := s["required"].([]string); ok {
				for _, name := range req {
					if _, present := m[name]; !present {
						return path + "." + name + ": is required"
					}
				}
			}
			if props != nil {
				for k, val := range m {
					if ps, has := props[k]; has {
						if msg := validateValue(ps, val, path+"."+k); msg != "" {
							return msg
						}
					} else if ap, ok := s["additionalProperties"].(bool); ok && !ap {
						return path + ": contains an unknown argument"
					}
				}
			} else if ap, ok := s["additionalProperties"].(bool); ok && !ap {
				if len(m) > 0 {
					return path + ": contains an unknown argument"
				}
			}
		}
	}
	// array keywords
	if arr, isArr := v.([]any); isArr {
		if items, ok := s["items"]; ok {
			for i, x := range arr {
				if msg := validateValue(items, x, fmt.Sprintf("%s[%d]", path, i)); msg != "" {
					return msg
				}
			}
		}
		if min, ok := intKeyword(s["minItems"]); ok && len(arr) < min {
			return fmt.Sprintf("%s: must contain at least %d items", path, min)
		}
		if max, ok := intKeyword(s["maxItems"]); ok && len(arr) > max {
			return fmt.Sprintf("%s: must contain at most %d items", path, max)
		}
	}
	// string keywords
	if str, isStr := v.(string); isStr {
		n := utf8.RuneCountInString(str)
		if min, ok := intKeyword(s["minLength"]); ok && n < min {
			return fmt.Sprintf("%s: must be at least %d characters", path, min)
		}
		if max, ok := intKeyword(s["maxLength"]); ok && n > max {
			return fmt.Sprintf("%s: must be at most %d characters", path, max)
		}
		if pat, ok := s["pattern"].(string); ok {
			if re := compilePattern(pat); re != nil && !re.MatchString(str) {
				return path + ": does not match the required pattern"
			}
		}
	}
	// number keywords
	if f, isNum := v.(float64); isNum {
		if min, ok := floatKeyword(s["minimum"]); ok && f < min {
			return fmt.Sprintf("%s: must be >= %v", path, min)
		}
		if max, ok := floatKeyword(s["maximum"]); ok && f > max {
			return fmt.Sprintf("%s: must be <= %v", path, max)
		}
	}
	return ""
}

func jsonEqual(a, b any) bool {
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return string(ab) == string(bb)
}

func matchesType(t any, v any) bool {
	switch tt := t.(type) {
	case string:
		return matchesOneType(tt, v)
	case []any:
		for _, x := range tt {
			if s, ok := x.(string); ok && matchesOneType(s, v) {
				return true
			}
		}
		return false
	}
	return true
}

func matchesOneType(t string, v any) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && !math.IsInf(f, 0) && f == math.Trunc(f)
	}
	return true
}

func intKeyword(v any) (int, bool) {
	if f, ok := floatKeyword(v); ok {
		return int(f), true
	}
	return 0, false
}

func floatKeyword(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// extractBearer returns the Bearer credential of the Authorization header ("").
func extractBearer(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}
