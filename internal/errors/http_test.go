package errors

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResourceMetadataURL(t *testing.T) {
	cases := []struct {
		host    string
		profile Profile
		want    string
	}{
		{"mcp.example.com", ProfileMCP, "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"},
		{"api.example.com:8443", ProfileAPI, "https://api.example.com:8443/.well-known/oauth-protected-resource/api"},
		{"board.example.com", ProfileBoard, "https://board.example.com/.well-known/oauth-protected-resource/board"},
		{"[::1]:8443", ProfileMCP, "https://[::1]:8443/.well-known/oauth-protected-resource/mcp"},
	}
	for _, tc := range cases {
		got, err := ResourceMetadataURL(tc.host, tc.profile)
		if err != nil {
			t.Errorf("ResourceMetadataURL(%q, %q) error: %v", tc.host, tc.profile, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ResourceMetadataURL(%q, %q) = %q, want %q", tc.host, tc.profile, got, tc.want)
		}
	}
}

func TestResourceMetadataURLRejectsBadInputs(t *testing.T) {
	badHosts := []string{"", " ", "bad host", "example.com/path", "https://example.com", `evil"x`, "user@example.com", "example.com?x=1", "example.com\nX: y"}
	for _, host := range badHosts {
		if got, err := ResourceMetadataURL(host, ProfileMCP); err == nil {
			t.Errorf("ResourceMetadataURL(%q) = %q, want error", host, got)
		}
	}
	for _, profile := range []Profile{"", ProfileConsole, "unknown", "../../x"} {
		if got, err := ResourceMetadataURL("example.com", profile); err == nil {
			t.Errorf("ResourceMetadataURL(profile %q) = %q, want error", profile, got)
		}
	}
}

func TestWWWAuthenticateThreePatterns(t *testing.T) {
	cases := []struct {
		name    string
		call    func() (string, error)
		want    string
		profile string
	}{
		{
			name:    "missing token (401, no error parameter)",
			call:    func() (string, error) { return WWWAuthenticateMissingToken("mcp.example.com", ProfileMCP) },
			want:    `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`,
			profile: "mcp",
		},
		{
			name:    "invalid or expired token (401, invalid_token)",
			call:    func() (string, error) { return WWWAuthenticateInvalidToken("mcp.example.com", ProfileMCP) },
			want:    `Bearer error="invalid_token", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`,
			profile: "mcp",
		},
		{
			name: "insufficient scope (403, insufficient_scope + scope)",
			call: func() (string, error) {
				return WWWAuthenticateInsufficientScope("board.example.com", ProfileBoard, "board:read files:write")
			},
			want:    `Bearer error="insufficient_scope", scope="board:read files:write", resource_metadata="https://board.example.com/.well-known/oauth-protected-resource/board"`,
			profile: "board",
		},
	}
	for _, tc := range cases {
		got, err := tc.call()
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
		meta := `resource_metadata="https://` + strings.Split(tc.want, "https://")[1]
		if !strings.Contains(got, `resource_metadata="https://`) {
			t.Errorf("%s: resource_metadata missing from %q", tc.name, got)
		}
		if !strings.Contains(got, "/.well-known/oauth-protected-resource/"+tc.profile+`"`) {
			t.Errorf("%s: profile metadata path missing from %q (%s)", tc.name, got, meta)
		}
		if !strings.HasPrefix(got, "Bearer ") {
			t.Errorf("%s: challenge must start with Bearer: %q", tc.name, got)
		}
	}
	// The missing-token pattern must not contain an error parameter.
	missing, _ := WWWAuthenticateMissingToken("example.com", ProfileAPI)
	if strings.Contains(missing, "error=") {
		t.Errorf("missing-token challenge must not carry error: %q", missing)
	}
	if strings.Contains(missing, "scope=") {
		t.Errorf("missing-token challenge must not carry scope: %q", missing)
	}
	// Generic builder equals the dedicated helpers.
	for _, spec := range []struct {
		kind ChallengeKind
		call func() (string, error)
	}{
		{ChallengeMissingToken, func() (string, error) { return WWWAuthenticate(ChallengeMissingToken, "example.com", ProfileMCP, "") }},
		{ChallengeInvalidToken, func() (string, error) { return WWWAuthenticate(ChallengeInvalidToken, "example.com", ProfileMCP, "") }},
		{ChallengeInsufficientScope, func() (string, error) {
			return WWWAuthenticate(ChallengeInsufficientScope, "example.com", ProfileMCP, "mcp:tools")
		}},
	} {
		got, err := spec.call()
		if err != nil {
			t.Fatalf("WWWAuthenticate(%d): %v", spec.kind, err)
		}
		if !strings.Contains(got, `resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp"`) {
			t.Errorf("WWWAuthenticate(%d) = %q lacks resource_metadata", spec.kind, got)
		}
	}
}

func TestWWWAuthenticateRejectsBadInputs(t *testing.T) {
	if got, err := WWWAuthenticate(ChallengeInsufficientScope, "example.com", ProfileMCP, ""); err == nil {
		t.Errorf("empty scope accepted: %q", got)
	}
	for _, scope := range []string{`a"b`, `a\b`, " lead", "trail ", "two  spaces", "tab\tchar", "new\nline"} {
		if got, err := WWWAuthenticate(ChallengeInsufficientScope, "example.com", ProfileMCP, scope); err == nil {
			t.Errorf("invalid scope %q accepted: %q", scope, got)
		}
	}
	if got, err := WWWAuthenticate(ChallengeKind(99), "example.com", ProfileMCP, ""); err == nil {
		t.Errorf("unknown kind accepted: %q", got)
	}
	if got, err := WWWAuthenticate(ChallengeInvalidToken, `bad"host`, ProfileMCP, ""); err == nil {
		t.Errorf("bad host accepted: %q", got)
	}
	if got, err := WWWAuthenticateMissingToken("example.com", ProfileConsole); err == nil {
		t.Errorf("console profile accepted: %q", got)
	}
}

func TestWriteHTTP(t *testing.T) {
	rec := httptest.NewRecorder()
	e := New("SV_REQ402").WithDetail("If-Match mismatch").WithLocation("header.If-Match")
	WriteHTTP(rec, e)

	if rec.Code != 412 {
		t.Fatalf("status = %d, want 412", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	var got Error
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("body is not JSON: %v (%q)", err, rec.Body.String())
	}
	if got.Code != "SV_REQ402" || got.Name != "PRECONDITION_FAILED" || got.Layer != "protocol" ||
		got.HTTPStatus != 412 || got.Retryable || got.Detail != "If-Match mismatch" || got.Location != "header.If-Match" {
		t.Errorf("body = %+v", got)
	}
}

func TestWriteHTTPNilAndBadStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTP(rec, nil)
	if rec.Code != 500 {
		t.Errorf("nil error status = %d, want 500", rec.Code)
	}
	var got Error
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Code != "SV_SYS902" {
		t.Errorf("nil error body = %q (%v)", rec.Body.String(), err)
	}

	rec = httptest.NewRecorder()
	WriteHTTP(rec, &Error{Code: "SV_SYS902", Name: "INTERNAL_ERROR", HTTPStatus: 0})
	if rec.Code != 500 {
		t.Errorf("bad status fallback = %d, want 500", rec.Code)
	}
	// A nil ResponseWriter must not panic.
	WriteHTTP(nil, New("SV_REQ101"))
}

func TestWriteBearerError(t *testing.T) {
	rec := httptest.NewRecorder()
	if err := WriteBearerError(rec, New("SV_OAU201"), "mcp.example.com", ProfileMCP, ChallengeMissingToken, ""); err != nil {
		t.Fatalf("missing token: %v", err)
	}
	if rec.Code != 401 {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	wantHeader := `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`
	if got := rec.Header().Get("WWW-Authenticate"); got != wantHeader {
		t.Errorf("WWW-Authenticate = %q, want %q", got, wantHeader)
	}

	rec = httptest.NewRecorder()
	if err := WriteBearerError(rec, New("SV_OAU202"), "mcp.example.com", ProfileMCP, ChallengeInvalidToken, ""); err != nil {
		t.Fatalf("invalid token: %v", err)
	}
	if rec.Code != 401 {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	wantHeader = `Bearer error="invalid_token", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`
	if got := rec.Header().Get("WWW-Authenticate"); got != wantHeader {
		t.Errorf("WWW-Authenticate = %q, want %q", got, wantHeader)
	}
	var body Error
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Code != "SV_OAU202" {
		t.Errorf("body = %q (%v)", rec.Body.String(), err)
	}

	rec = httptest.NewRecorder()
	if err := WriteBearerError(rec, New("SV_AUT201"), "api.example.com", ProfileAPI, ChallengeInsufficientScope, "files:read"); err != nil {
		t.Fatalf("insufficient scope: %v", err)
	}
	if rec.Code != 403 {
		t.Errorf("status = %d, want 403", rec.Code)
	}
	wantHeader = `Bearer error="insufficient_scope", scope="files:read", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/api"`
	if got := rec.Header().Get("WWW-Authenticate"); got != wantHeader {
		t.Errorf("WWW-Authenticate = %q, want %q", got, wantHeader)
	}
	if !strings.Contains(rec.Body.String(), `"code":"SV_AUT201"`) {
		t.Errorf("body = %q", rec.Body.String())
	}
}

func TestWriteBearerErrorValidation(t *testing.T) {
	// Status mismatch: 403 error with a 401 challenge, and vice versa.
	rec := httptest.NewRecorder()
	if err := WriteBearerError(rec, New("SV_AUT201"), "example.com", ProfileMCP, ChallengeInvalidToken, ""); err == nil {
		t.Error("403 error with invalid_token challenge accepted")
	}
	if rec.Body.Len() != 0 || rec.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("response written despite validation error: %q %v", rec.Body.String(), rec.Header())
	}
	rec = httptest.NewRecorder()
	if err := WriteBearerError(rec, New("SV_OAU202"), "example.com", ProfileMCP, ChallengeInsufficientScope, "x"); err == nil {
		t.Error("401 error with insufficient_scope challenge accepted")
	}
	if err := WriteBearerError(rec, New("SV_OAU202"), "bad host", ProfileMCP, ChallengeInvalidToken, ""); err == nil {
		t.Error("bad host accepted")
	}
	if err := WriteBearerError(rec, nil, "example.com", ProfileMCP, ChallengeInvalidToken, ""); err == nil {
		t.Error("nil error accepted")
	}
	if err := WriteBearerError(rec, New("SV_AUT201"), "example.com", ProfileMCP, ChallengeInsufficientScope, ""); err == nil {
		t.Error("empty scope accepted")
	}
	if err := WriteBearerError(nil, New("SV_OAU202"), "example.com", ProfileMCP, ChallengeInvalidToken, ""); err == nil {
		t.Error("nil writer accepted")
	}
}

var _ http.ResponseWriter = (*httptest.ResponseRecorder)(nil)
