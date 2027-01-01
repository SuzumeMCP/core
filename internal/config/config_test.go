package config

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	ierrors "github.com/SuzumeMCP/server/internal/errors"
)

func noEnv(string) (string, bool) { return "", false }

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func loadContent(t *testing.T, content string) (*Config, error) {
	t.Helper()
	path := writeConfigFile(t, content)
	return Load(Options{ConfigPath: path, LookupEnv: noEnv})
}

func mustLoad(t *testing.T, content string) *Config {
	t.Helper()
	cfg, err := loadContent(t, content)
	if err != nil {
		t.Fatalf("Load(%q) failed: %v", content, err)
	}
	return cfg
}

func requireConfigError(t *testing.T, err error) *ierrors.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected CO_CFG101 error, got nil")
	}
	typed, ok := ierrors.As(err)
	if !ok {
		t.Fatalf("error is not a typed *errors.Error: %T %v", err, err)
	}
	if typed.Code != "CO_CFG101" || typed.Name != "INVALID_CONFIG" {
		t.Errorf("error code/name = %q/%q, want CO_CFG101/INVALID_CONFIG", typed.Code, typed.Name)
	}
	if typed.HTTPStatus != http.StatusBadRequest {
		t.Errorf("error http_status = %d, want 400", typed.HTTPStatus)
	}
	if typed.Layer != ierrors.LayerProtocol {
		t.Errorf("error layer = %q, want protocol", typed.Layer)
	}
	if typed.Retryable {
		t.Errorf("error retryable = true, want false")
	}
	if !strings.Contains(err.Error(), "CO_CFG101") {
		t.Errorf("error text does not mention CO_CFG101: %q", err.Error())
	}
	if !ierrors.IsCode(err, ierrors.CodeInvalidConfig) {
		t.Errorf("IsCode(err, CO_CFG101) = false")
	}
	return typed
}

func TestDefaultsMatchDocs(t *testing.T) {
	cfg := Default()
	if err := validateCrossField(cfg); err != nil {
		t.Fatalf("default config fails cross-field validation: %v", err)
	}

	// A missing implicit default config file must yield defaults without error.
	loaded, err := Load(Options{LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load with no config file: %v", err)
	}
	for name, c := range map[string]*Config{"Default()": cfg, "Load()": loaded} {
		if c.Experimental.Enabled {
			t.Errorf("%s: experimental.enabled = true, want false", name)
		}
		if len(c.Experimental.Features) != 0 {
			t.Errorf("%s: experimental.features = %v, want empty", name, c.Experimental.Features)
		}
		if c.OAuth.DCRMode != "disabled" || c.OAuth.DCRPendingTTLSec != 86400 || !c.OAuth.CIMDEnabled ||
			c.OAuth.AccessTokenTTLSec != 3600 || c.OAuth.AuthCodeTTLSec != 60 || c.OAuth.CodeTTLSec != 600 {
			t.Errorf("%s: OAuth defaults wrong: %+v", name, c.OAuth)
		}
		wantConsole := Console{
			AccessTokenTTLSec: 600, SessionIdleTTLSec: 43200, SessionMaxTTLSec: 86400,
			ReauthTTLSec: 300, MFA: "webauthn", AllowedOrigins: []string{}, RefreshRotation: true,
			SocketPath: "/run/suzumemcp/console.sock",
		}
		if !reflect.DeepEqual(c.Console, wantConsole) {
			t.Errorf("%s: Console = %+v, want %+v", name, c.Console, wantConsole)
		}
		wantServer := Server{Listen: "127.0.0.1:8080", TLSCert: "", TLSKey: ""}
		if c.Server != wantServer {
			t.Errorf("%s: Server = %+v, want %+v", name, c.Server, wantServer)
		}
		if c.MCP.StaticBearerEnabled != true || c.MCP.AIToolsEnabled != false || c.MCP.ToolTimeoutSec != 90 {
			t.Errorf("%s: MCP defaults wrong: %+v", name, c.MCP)
		}
		if c.API.EventsLongPollSec != 30 || c.API.UploadsEnabled != true {
			t.Errorf("%s: API defaults wrong: %+v", name, c.API)
		}
		if c.Files.ShareEnabled != true || c.Files.WebDAVEnabled != true {
			t.Errorf("%s: Files defaults wrong: %+v", name, c.Files)
		}
		if c.Limits.StorageMaxBytes != 10737418240 || c.Limits.ContentMaxBytes != 1073741824 || c.Limits.ChunkMaxBytes != 8388608 {
			t.Errorf("%s: Limits defaults wrong: %+v", name, c.Limits)
		}
		if c.PreSignatureBodyMaxBytes != 65536 {
			t.Errorf("%s: pre_signature_body_max_bytes = %d, want 65536", name, c.PreSignatureBodyMaxBytes)
		}
		if c.PublicURL != "" {
			t.Errorf("%s: public_url = %q, want empty", name, c.PublicURL)
		}
		if len(c.TrustedProxies) != 0 {
			t.Errorf("%s: trusted_proxies = %v, want empty", name, c.TrustedProxies)
		}
		if c.DataDir != "/var/lib/suzumemcp" {
			t.Errorf("%s: data_dir = %q", name, c.DataDir)
		}
		if c.MasterKeyPath != "/etc/suzumemcp/master.key" {
			t.Errorf("%s: master_key_path = %q", name, c.MasterKeyPath)
		}
		if c.FeatureView() == nil || c.FeatureView().IsEnabled("foo") {
			t.Errorf("%s: FeatureView default wrong", name)
		}
		if c.ProxyTrust() == nil || c.ProxyTrust().TrustsAny() {
			t.Errorf("%s: ProxyTrust default must trust nobody", name)
		}
	}
}

func TestFullConfigFile(t *testing.T) {
	content := `
# full example
public_url = "https://Example.COM:443/" # trailing comment
trusted_proxies = [
  "10.0.0.0/8",   # private
  'fd00::/8',
]
data_dir = "/srv/suzume/data/"
master_key_path = "/run/secrets/suzume-master.key"
pre_signature_body_max_bytes = 65_536

[experimental]
enabled = true

[experimental.features]
"dev.echo" = true
foo = true
bar = false

[oauth]
dcr_mode = "approval_required"
dcr_pending_ttl_sec = 7200
cimd_enabled = false
access_token_ttl_sec = 1200
auth_code_ttl_sec = 90
code_ttl_sec = 900

[console]
access_token_ttl_sec = 300
session_idle_ttl_sec = 3600
session_max_ttl_sec = 7200
reauth_ttl_sec = 60
mfa = 'totp'
allowed_origins = ["https://Console.Example.COM/", "http://localhost:5173"]
refresh_rotation = false

[mcp]
static_bearer_enabled = false
ai_tools_enabled = true
tool_timeout_sec = 120

[api]
events_long_poll_sec = 60
uploads_enabled = false

[files]
share_enabled = false
webdav_enabled = false

[limits]
storage_max_bytes = 4_000_000_000
content_max_bytes = 2_000_000_000
chunk_max_bytes = 1_000_000
`
	cfg := mustLoad(t, content)

	if cfg.PublicURL != "https://example.com" {
		t.Errorf("public_url = %q, want normalized https://example.com", cfg.PublicURL)
	}
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"10.0.0.0/8", "fd00::/8"}) {
		t.Errorf("trusted_proxies = %v", cfg.TrustedProxies)
	}
	if cfg.DataDir != "/srv/suzume/data" {
		t.Errorf("data_dir = %q, want /srv/suzume/data", cfg.DataDir)
	}
	if cfg.MasterKeyPath != "/run/secrets/suzume-master.key" {
		t.Errorf("master_key_path = %q", cfg.MasterKeyPath)
	}
	if cfg.PreSignatureBodyMaxBytes != 65536 {
		t.Errorf("pre_signature_body_max_bytes = %d", cfg.PreSignatureBodyMaxBytes)
	}

	if !cfg.Experimental.Enabled {
		t.Errorf("experimental.enabled = false, want true")
	}
	wantFeatures := map[string]bool{"dev.echo": true, "foo": true, "bar": false}
	if !reflect.DeepEqual(cfg.Experimental.Features, wantFeatures) {
		t.Errorf("experimental.features = %v, want %v", cfg.Experimental.Features, wantFeatures)
	}
	view := cfg.FeatureView()
	if !view.MasterEnabled() || !view.IsEnabled("dev.echo") || !view.IsEnabled("foo") || view.IsEnabled("bar") || view.IsEnabled("missing") {
		t.Errorf("FeatureView wrong: %+v", view)
	}
	if got := view.EffectiveFeatures(); !reflect.DeepEqual(got, []string{"dev.echo", "foo"}) {
		t.Errorf("EffectiveFeatures = %v, want [dev.echo foo]", got)
	}

	wantOAuth := OAuth{
		DCRMode: "approval_required", DCRPendingTTLSec: 7200, CIMDEnabled: false,
		AccessTokenTTLSec: 1200, AuthCodeTTLSec: 90, CodeTTLSec: 900,
	}
	if cfg.OAuth != wantOAuth {
		t.Errorf("OAuth = %+v, want %+v", cfg.OAuth, wantOAuth)
	}
	wantConsole := Console{
		AccessTokenTTLSec: 300, SessionIdleTTLSec: 3600, SessionMaxTTLSec: 7200, ReauthTTLSec: 60,
		MFA: "totp", AllowedOrigins: []string{"https://console.example.com", "http://localhost:5173"}, RefreshRotation: false,
		SocketPath: "/run/suzumemcp/console.sock",
	}
	if !reflect.DeepEqual(cfg.Console, wantConsole) {
		t.Errorf("Console = %+v, want %+v", cfg.Console, wantConsole)
	}
	if cfg.MCP.StaticBearerEnabled != false || cfg.MCP.AIToolsEnabled != true || cfg.MCP.ToolTimeoutSec != 120 {
		t.Errorf("MCP = %+v", cfg.MCP)
	}
	if cfg.API.EventsLongPollSec != 60 || cfg.API.UploadsEnabled != false {
		t.Errorf("API = %+v", cfg.API)
	}
	if cfg.Files.ShareEnabled != false || cfg.Files.WebDAVEnabled != false {
		t.Errorf("Files = %+v", cfg.Files)
	}
	wantLimits := Limits{StorageMaxBytes: 4_000_000_000, ContentMaxBytes: 2_000_000_000, ChunkMaxBytes: 1_000_000}
	if cfg.Limits != wantLimits {
		t.Errorf("Limits = %+v, want %+v", cfg.Limits, wantLimits)
	}
}

func TestDottedKeysAtRoot(t *testing.T) {
	cfg := mustLoad(t, `
experimental.enabled = true
experimental.features.foo = true
experimental.features."dev.bar" = true
oauth.dcr_mode = "open"
`)
	if !cfg.Experimental.Enabled {
		t.Errorf("experimental.enabled = false")
	}
	if !cfg.FeatureView().IsEnabled("foo") || !cfg.FeatureView().IsEnabled("dev.bar") {
		t.Errorf("dotted experimental.features toggles not enabled: %v", cfg.Experimental.Features)
	}
	if cfg.OAuth.DCRMode != "open" {
		t.Errorf("oauth.dcr_mode = %q", cfg.OAuth.DCRMode)
	}
}

func TestUnknownKeysRejected(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantKey string
	}{
		{"unknown top-level", "mystery = 1", `"mystery"`},
		{"unknown scalar in table", "[oauth]\nmystery = true", `"oauth.mystery"`},
		{"unknown nested table", "[oauth.extra]\nx = 1", `"oauth.extra"`},
		{"unknown empty table", "[mystery]", `"mystery"`},
		{"known table used as scalar", "oauth = 1", `"oauth"`},
		{"unknown under features is a value not a key", "[experimental.features]\nfoo = true\n[experimental.features.bar]\nbaz = true", `"experimental.features.bar"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadContent(t, tc.content)
			typed := requireConfigError(t, err)
			if !strings.Contains(typed.Detail, "unknown configuration key") {
				t.Errorf("detail = %q, want unknown key wording", typed.Detail)
			}
			if !strings.Contains(err.Error(), tc.wantKey) {
				t.Errorf("error = %q, want mention of %s", err.Error(), tc.wantKey)
			}
		})
	}
}

func TestTypeMismatchesRejected(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantKey string
		wantTyp string
	}{
		{"bool given string", `experimental.enabled = "yes"`, "experimental.enabled", "boolean"},
		{"bool given int", "oauth.cimd_enabled = 1", "oauth.cimd_enabled", "boolean"},
		{"int given string", `oauth.dcr_pending_ttl_sec = "600"`, "oauth.dcr_pending_ttl_sec", "integer"},
		{"int given bool", "oauth.dcr_pending_ttl_sec = true", "oauth.dcr_pending_ttl_sec", "integer"},
		{"string given int", "public_url = 123", "public_url", "string"},
		{"enum given int", "oauth.dcr_mode = 3", "oauth.dcr_mode", "string"},
		{"array given string", `trusted_proxies = "10.0.0.0/8"`, "trusted_proxies", "array of strings"},
		{"array with non-string", `trusted_proxies = ["10.0.0.0/8", 10]`, "trusted_proxies", "array of strings"},
		{"origins with bool", `console.allowed_origins = [true]`, "console.allowed_origins", "array of strings"},
		{"features given bool", "experimental.features = true", "experimental.features", "table of feature name = boolean"},
		{"feature toggle given string", "[experimental.features]\nfoo = \"true\"", "experimental.features", "boolean"},
		{"int overflow", "oauth.dcr_pending_ttl_sec = 99999999999999999999999999", "", "integer out of range"},
		{"mcp tool timeout string", `mcp.tool_timeout_sec = "90"`, "mcp.tool_timeout_sec", "integer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadContent(t, tc.content)
			typed := requireConfigError(t, err)
			if !strings.Contains(typed.Detail, tc.wantTyp) {
				t.Errorf("detail = %q, want mention of %q", typed.Detail, tc.wantTyp)
			}
			if tc.wantKey != "" && !strings.Contains(typed.Detail, tc.wantKey) {
				t.Errorf("detail = %q, want mention of key %q", typed.Detail, tc.wantKey)
			}
		})
	}
}

func TestOutOfRangeValuesRejected(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantKey string
		wantSub string
	}{
		{"console access token below min", "console.access_token_ttl_sec = 299", "console.access_token_ttl_sec", "at least 300"},
		{"console access token above max", "console.access_token_ttl_sec = 901", "console.access_token_ttl_sec", "allowed 300..900"},
		{"console reauth below min", "console.reauth_ttl_sec = 59", "console.reauth_ttl_sec", "at least 60"},
		{"console reauth above max", "console.reauth_ttl_sec = 301", "console.reauth_ttl_sec", "allowed 60..300"},
		{"console session idle below min", "console.session_idle_ttl_sec = 299", "console.session_idle_ttl_sec", "at least 300"},
		{"console session idle above max", "console.session_idle_ttl_sec = 86401", "console.session_idle_ttl_sec", "allowed 300..86400"},
		{"console session max below min", "console.session_max_ttl_sec = 299", "console.session_max_ttl_sec", "at least 300"},
		{"console session max above cap", "console.session_max_ttl_sec = 604801", "console.session_max_ttl_sec", "allowed 300..604800"},
		{"events long poll above max", "api.events_long_poll_sec = 61", "api.events_long_poll_sec", "allowed 1..60"},
		{"events long poll zero", "api.events_long_poll_sec = 0", "api.events_long_poll_sec", "at least 1"},
		{"mcp tool timeout zero", "mcp.tool_timeout_sec = 0", "mcp.tool_timeout_sec", "at least 1"},
		{"mcp tool timeout negative", "mcp.tool_timeout_sec = -1", "mcp.tool_timeout_sec", "at least 1"},
		{"mcp tool timeout above max", "mcp.tool_timeout_sec = 301", "mcp.tool_timeout_sec", "allowed 1..300"},
		{"pre signature zero", "pre_signature_body_max_bytes = 0", "pre_signature_body_max_bytes", "at least 1"},
		{"pre signature above cap", "pre_signature_body_max_bytes = 1048577", "pre_signature_body_max_bytes", "allowed 1..1048576"},
		{"storage zero", "limits.storage_max_bytes = 0", "limits.storage_max_bytes", "at least 1"},
		{"content negative", "limits.content_max_bytes = -1", "limits.content_max_bytes", "at least 1"},
		{"chunk zero", "limits.chunk_max_bytes = 0", "limits.chunk_max_bytes", "at least 1"},
		{"oauth access token zero", "oauth.access_token_ttl_sec = 0", "oauth.access_token_ttl_sec", "at least 1"},
		{"oauth auth code zero", "oauth.auth_code_ttl_sec = 0", "oauth.auth_code_ttl_sec", "at least 1"},
		{"oauth code zero", "oauth.code_ttl_sec = 0", "oauth.code_ttl_sec", "at least 1"},
		{"oauth dcr pending zero", "oauth.dcr_pending_ttl_sec = 0", "oauth.dcr_pending_ttl_sec", "at least 1"},
		{"chunk exceeds content", "[limits]\nchunk_max_bytes = 2000\ncontent_max_bytes = 1000", "limits.chunk_max_bytes", "must not exceed"},
		{"content exceeds storage", "[limits]\nchunk_max_bytes = 100\ncontent_max_bytes = 2000\nstorage_max_bytes = 1000", "limits.content_max_bytes", "must not exceed"},
		{"idle exceeds max", "[console]\nsession_idle_ttl_sec = 600\nsession_max_ttl_sec = 300", "console.session_idle_ttl_sec", "must not exceed"},
		{"lowering max below default idle", "console.session_max_ttl_sec = 300", "console.session_idle_ttl_sec", "must not exceed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadContent(t, tc.content)
			typed := requireConfigError(t, err)
			if !strings.Contains(typed.Detail, tc.wantKey) {
				t.Errorf("detail = %q, want mention of key %q", typed.Detail, tc.wantKey)
			}
			if !strings.Contains(typed.Detail, tc.wantSub) {
				t.Errorf("detail = %q, want %q", typed.Detail, tc.wantSub)
			}
		})
	}
}

func TestMCPToolTimeoutSec(t *testing.T) {
	// Default is 90 seconds, above api.events_long_poll_sec's maximum (60s).
	if got := Default().MCP.ToolTimeoutSec; got != 90 {
		t.Fatalf("default mcp.tool_timeout_sec = %d, want 90", got)
	}
	if Default().MCP.ToolTimeoutSec <= MaxEventsLongPollSec {
		t.Fatalf("default mcp.tool_timeout_sec %d must exceed api.events_long_poll_sec max %d",
			Default().MCP.ToolTimeoutSec, MaxEventsLongPollSec)
	}

	// Boundary values 1 and 300 are accepted from TOML, environment and flags.
	for _, sec := range []int64{1, 90, 300} {
		cfg := mustLoad(t, fmt.Sprintf("[mcp]\ntool_timeout_sec = %d\n", sec))
		if cfg.MCP.ToolTimeoutSec != sec {
			t.Errorf("TOML tool_timeout_sec = %d: got %d", sec, cfg.MCP.ToolTimeoutSec)
		}
		lookup := func(name string) (string, bool) {
			if name == "SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC" {
				return fmt.Sprintf(" %d ", sec), true
			}
			return "", false
		}
		cfg, err := Load(Options{LookupEnv: lookup})
		if err != nil {
			t.Fatalf("env tool_timeout_sec = %d: %v", sec, err)
		}
		if cfg.MCP.ToolTimeoutSec != sec {
			t.Errorf("env SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC=%d: got %d", sec, cfg.MCP.ToolTimeoutSec)
		}
		cfg = mustLoadWithFlags(t, "", map[string]string{"mcp.tool_timeout_sec": fmt.Sprintf("%d", sec)})
		if cfg.MCP.ToolTimeoutSec != sec {
			t.Errorf("flag tool_timeout_sec = %d: got %d", sec, cfg.MCP.ToolTimeoutSec)
		}
	}

	// Out-of-range values fail with CO_CFG101 from every layer.
	for _, raw := range []int64{0, -1, 301} {
		_, err := loadContent(t, fmt.Sprintf("mcp.tool_timeout_sec = %d", raw))
		typed := requireConfigError(t, err)
		if !strings.Contains(typed.Detail, "mcp.tool_timeout_sec") {
			t.Errorf("TOML tool_timeout_sec = %d: detail = %q", raw, typed.Detail)
		}
		lookup := func(name string) (string, bool) {
			if name == "SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC" {
				return fmt.Sprintf("%d", raw), true
			}
			return "", false
		}
		_, err = Load(Options{LookupEnv: lookup})
		requireConfigError(t, err)
		_, err = Load(Options{LookupEnv: noEnv, Flags: map[string]string{"mcp.tool_timeout_sec": fmt.Sprintf("%d", raw)}})
		requireConfigError(t, err)
	}

	// A non-integer TOML value (float) is a CO_CFG101 load error.
	if _, err := loadContent(t, "mcp.tool_timeout_sec = 1.5"); err == nil {
		t.Fatal("TOML float mcp.tool_timeout_sec was accepted, want CO_CFG101")
	} else {
		requireConfigError(t, err)
	}

	// The default applies when no layer sets the key.
	if cfg := mustLoad(t, ""); cfg.MCP.ToolTimeoutSec != 90 {
		t.Errorf("unset mcp.tool_timeout_sec = %d, want 90", cfg.MCP.ToolTimeoutSec)
	}
}

func TestEnumValues(t *testing.T) {
	for _, mode := range []string{"disabled", "approval_required", "open", "initial_access_token"} {
		cfg := mustLoad(t, `oauth.dcr_mode = "`+mode+`"`)
		if cfg.OAuth.DCRMode != mode {
			t.Errorf("oauth.dcr_mode = %q, want %q", cfg.OAuth.DCRMode, mode)
		}
	}
	for _, mfa := range []string{"webauthn", "totp"} {
		cfg := mustLoad(t, `console.mfa = "`+mfa+`"`)
		if cfg.Console.MFA != mfa {
			t.Errorf("console.mfa = %q, want %q", cfg.Console.MFA, mfa)
		}
	}

	_, err := loadContent(t, `oauth.dcr_mode = "sometimes"`)
	typed := requireConfigError(t, err)
	if !strings.Contains(typed.Detail, "oauth.dcr_mode") || !strings.Contains(typed.Detail, "allowed: disabled, approval_required, open, initial_access_token") {
		t.Errorf("dcr_mode detail = %q", typed.Detail)
	}
	if strings.Contains(err.Error(), "sometimes") {
		t.Errorf("enum error echoed the invalid value: %q", err.Error())
	}

	_, err = loadContent(t, `console.mfa = "sms"`)
	typed = requireConfigError(t, err)
	if !strings.Contains(typed.Detail, "console.mfa") || !strings.Contains(typed.Detail, "webauthn, totp") {
		t.Errorf("mfa detail = %q", typed.Detail)
	}
	if strings.Contains(err.Error(), "sms") {
		t.Errorf("enum error echoed the invalid value: %q", err.Error())
	}
}

func TestPathValidation(t *testing.T) {
	cfg := mustLoad(t, "data_dir = \"/var/lib/suzume/./data/\"\nmaster_key_path = \"/etc/suzume/../suzumemcp/master.key\"")
	if cfg.DataDir != "/var/lib/suzume/data" {
		t.Errorf("data_dir = %q, want cleaned path", cfg.DataDir)
	}
	if cfg.MasterKeyPath != "/etc/suzumemcp/master.key" {
		t.Errorf("master_key_path = %q, want cleaned path", cfg.MasterKeyPath)
	}
	for _, content := range []string{
		`data_dir = "relative/data"`,
		`data_dir = ""`,
		`master_key_path = "master.key"`,
		`master_key_path = ""`,
	} {
		_, err := loadContent(t, content)
		requireConfigError(t, err)
	}
}

func TestPublicURLNormalization(t *testing.T) {
	valid := []struct{ raw, want string }{
		{"https://Example.COM", "https://example.com"},
		{"https://Example.COM/", "https://example.com"},
		{"https://example.com:443", "https://example.com"},
		{"https://example.com:443///", "https://example.com"},
		{"https://example.com/base/", "https://example.com/base"},
		{"https://Example.com:8443/base", "https://example.com:8443/base"},
		{"  https://Example.com  ", "https://example.com"},
		{"", ""},
		{"https://[2001:db8::1]:443/", "https://[2001:db8::1]"},
	}
	for _, tc := range valid {
		cfg := mustLoad(t, `public_url = "`+tc.raw+`"`)
		if cfg.PublicURL != tc.want {
			t.Errorf("public_url %q => %q, want %q", tc.raw, cfg.PublicURL, tc.want)
		}
	}

	invalid := []string{
		"http://example.com",
		"ftp://example.com",
		"example.com",
		"https://",
		"https:///path",
		"https://user:pass@example.com",
		"https://example.com?x=1",
		"https://example.com?",
		"https://example.com#frag",
		"https://example.com/a b",
		"https://exa mple.com",
		"https://example.com:99999",
		"https://example.com:abc",
		"https://*.example.com",
	}
	for _, raw := range invalid {
		_, err := loadContent(t, `public_url = "`+raw+`"`)
		typed := requireConfigError(t, err)
		if !strings.Contains(typed.Detail, "public_url") {
			t.Errorf("public_url %q: detail = %q", raw, typed.Detail)
		}
		if raw != "" && strings.Contains(err.Error(), raw) {
			t.Errorf("public_url error echoed the raw value: %q", err.Error())
		}
	}
}

func TestTrustedProxiesValidation(t *testing.T) {
	cfg := mustLoad(t, `trusted_proxies = ["10.0.0.0/8", "192.168.0.0/16", "fd00::/8", "127.0.0.1/32"]`)
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"10.0.0.0/8", "192.168.0.0/16", "fd00::/8", "127.0.0.1/32"}) {
		t.Errorf("trusted_proxies = %v", cfg.TrustedProxies)
	}
	if !cfg.ProxyTrust().TrustsAny() {
		t.Errorf("ProxyTrust().TrustsAny() = false, want true")
	}

	invalid := []struct {
		content string
		wantSub string
	}{
		{`trusted_proxies = ["10.0.0.1"]`, "entry 1"},
		{`trusted_proxies = ["10.0.0.0/33"]`, "entry 1"},
		{`trusted_proxies = ["bogus-value"]`, "entry 1"},
		{`trusted_proxies = [""]`, "entry 1"},
		{`trusted_proxies = ["10.0.0.0/8", "not-a-cidr"]`, "entry 2"},
	}
	for _, tc := range invalid {
		_, err := loadContent(t, tc.content)
		typed := requireConfigError(t, err)
		if !strings.Contains(typed.Detail, "trusted_proxies") || !strings.Contains(typed.Detail, tc.wantSub) {
			t.Errorf("%s: detail = %q, want trusted_proxies + %q", tc.content, typed.Detail, tc.wantSub)
		}
		if strings.Contains(err.Error(), "bogus-value") || strings.Contains(err.Error(), "not-a-cidr") {
			t.Errorf("CIDR error echoed the raw value: %q", err.Error())
		}
	}
}

// TestTrustedProxiesUnsetIgnoresForwardedHeaders is acceptance criterion 5:
// with trusted_proxies unset, X-Forwarded-For and CF-Connecting-IP are never
// trusted (platform.ProxyTrust integration).
func TestTrustedProxiesUnsetIgnoresForwardedHeaders(t *testing.T) {
	newReq := func(remote string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://files.example/f/tok", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		r.Header.Set("CF-Connecting-IP", "198.51.100.8")
		return r
	}

	configs := map[string]*Config{
		"defaults":         mustLoadDefaults(t),
		"explicit empty":   mustLoad(t, `trusted_proxies = []`),
		"cleared via flag": mustLoadWithFlags(t, `trusted_proxies = ["10.0.0.0/8"]`, map[string]string{"trusted_proxies": ""}),
	}
	for name, cfg := range configs {
		trust := cfg.ProxyTrust()
		if trust == nil || trust.TrustsAny() {
			t.Fatalf("%s: ProxyTrust trusts someone: %+v", name, trust)
		}
		if got := trust.ClientIP(newReq("203.0.113.9:1234")); got.String() != "203.0.113.9" {
			t.Errorf("%s: ClientIP = %s, want peer 203.0.113.9 (forwarding headers ignored)", name, got)
		}
	}

	// With direct peers untrusted, headers are still ignored even if
	// trusted_proxies is configured.
	cfgWithProxies := mustLoad(t, `trusted_proxies = ["10.0.0.0/8"]`)
	if got := cfgWithProxies.ProxyTrust().ClientIP(newReq("203.0.113.9:1234")); got.String() != "203.0.113.9" {
		t.Errorf("untrusted peer: ClientIP = %s, want 203.0.113.9", got)
	}
	// From a trusted peer, the headers are honored.
	if got := cfgWithProxies.ProxyTrust().ClientIP(newReq("10.1.2.3:5555")); got.String() != "198.51.100.8" {
		t.Errorf("trusted peer: ClientIP = %s, want CF-Connecting-IP 198.51.100.8", got)
	}
	// Malformed X-Forwarded-For from a trusted peer fails closed to the peer.
	bad := httptest.NewRequest(http.MethodGet, "https://files.example/f/tok", nil)
	bad.RemoteAddr = "10.1.2.3:5555"
	bad.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := cfgWithProxies.ProxyTrust().ClientIP(bad); got.String() != "10.1.2.3" {
		t.Errorf("malformed XFF: ClientIP = %s, want peer 10.1.2.3", got)
	}
}

func mustLoadDefaults(t *testing.T) *Config {
	t.Helper()
	cfg, err := Load(Options{LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	return cfg
}

func mustLoadWithFlags(t *testing.T, content string, flags map[string]string) *Config {
	t.Helper()
	path := writeConfigFile(t, content)
	cfg, err := Load(Options{ConfigPath: path, Flags: flags, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load with flags: %v", err)
	}
	return cfg
}

func TestPrecedenceFlagsOverEnvOverFileOverDefaults(t *testing.T) {
	fileContent := `
public_url = "https://file.example"
trusted_proxies = ["10.0.0.0/8"]

[console]
access_token_ttl_sec = 400

[experimental]
enabled = false

[experimental.features]
foo = false
`
	path := writeConfigFile(t, fileContent)
	env := map[string]string{
		"SUZUMEMCP_PUBLIC_URL":                   "https://env.example/",
		"SUZUMEMCP_CONSOLE_ACCESS_TOKEN_TTL_SEC": "500",
		"SUZUMEMCP_EXPERIMENTAL_ENABLED":         "true",
		"SUZUMEMCP_EXPERIMENTAL_FEATURES":        "foo=true,bar=true",
	}
	lookup := func(name string) (string, bool) { v, ok := env[name]; return v, ok }

	// File + environment (no flags): environment wins over the file.
	cfg, err := Load(Options{ConfigPath: path, LookupEnv: lookup})
	if err != nil {
		t.Fatalf("Load file+env: %v", err)
	}
	if cfg.PublicURL != "https://env.example" {
		t.Errorf("public_url = %q, want env value normalized", cfg.PublicURL)
	}
	if cfg.Console.AccessTokenTTLSec != 500 {
		t.Errorf("console.access_token_ttl_sec = %d, want env 500", cfg.Console.AccessTokenTTLSec)
	}
	if !cfg.Experimental.Enabled {
		t.Errorf("experimental.enabled = false, want env true")
	}
	if !cfg.FeatureView().IsEnabled("foo") || !cfg.FeatureView().IsEnabled("bar") {
		t.Errorf("feature view = %v, want foo and bar enabled from env", cfg.FeatureView().RequestedFeatures())
	}
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"10.0.0.0/8"}) {
		t.Errorf("trusted_proxies = %v, want file value (no env/flag)", cfg.TrustedProxies)
	}

	// Flag wins over environment, which wins over the file.
	cfg, err = Load(Options{
		ConfigPath: path,
		LookupEnv:  lookup,
		Flags: map[string]string{
			"public_url":                   "https://FLAG.Example:443/",
			"console.access_token_ttl_sec": "600",
			"experimental.features":        "foo=false,baz=true",
		},
	})
	if err != nil {
		t.Fatalf("Load with flags: %v", err)
	}
	if cfg.PublicURL != "https://flag.example" {
		t.Errorf("public_url = %q, want flag value normalized", cfg.PublicURL)
	}
	if cfg.Console.AccessTokenTTLSec != 600 {
		t.Errorf("console.access_token_ttl_sec = %d, want flag 600", cfg.Console.AccessTokenTTLSec)
	}
	// experimental.enabled came from the environment (no flag sets it here).
	if !cfg.Experimental.Enabled {
		t.Errorf("experimental.enabled = false, want env true")
	}
	if cfg.FeatureView().IsEnabled("foo") || !cfg.FeatureView().IsEnabled("baz") || cfg.FeatureView().IsEnabled("bar") {
		t.Errorf("feature override wrong: %v", cfg.FeatureView().RequestedFeatures())
	}

	// Defaults still apply when no layer sets a key.
	if cfg.OAuth.AccessTokenTTLSec != 3600 {
		t.Errorf("oauth.access_token_ttl_sec = %d, want default 3600", cfg.OAuth.AccessTokenTTLSec)
	}

	// File + no env + no flags: file wins over defaults.
	cfg, err = Load(Options{ConfigPath: path, LookupEnv: noEnv})
	if err != nil {
		t.Fatalf("Load file only: %v", err)
	}
	if cfg.PublicURL != "https://file.example" {
		t.Errorf("public_url = %q, want file", cfg.PublicURL)
	}
	if cfg.Console.AccessTokenTTLSec != 400 {
		t.Errorf("console.access_token_ttl_sec = %d, want file 400", cfg.Console.AccessTokenTTLSec)
	}
	if cfg.Experimental.Enabled || cfg.FeatureView().IsEnabled("foo") {
		t.Errorf("file sets master false: enabled=%v foo=%v", cfg.Experimental.Enabled, cfg.FeatureView().IsEnabled("foo"))
	}
	if cfg.OAuth.AccessTokenTTLSec != 3600 {
		t.Errorf("default changed: %d", cfg.OAuth.AccessTokenTTLSec)
	}
}

func TestEnvVarNames(t *testing.T) {
	want := map[string]string{
		"server.listen":                "SUZUMEMCP_SERVER_LISTEN",
		"server.tls_cert":              "SUZUMEMCP_SERVER_TLS_CERT",
		"server.tls_key":               "SUZUMEMCP_SERVER_TLS_KEY",
		"experimental.enabled":         "SUZUMEMCP_EXPERIMENTAL_ENABLED",
		"experimental.features":        "SUZUMEMCP_EXPERIMENTAL_FEATURES",
		"oauth.dcr_mode":               "SUZUMEMCP_OAUTH_DCR_MODE",
		"oauth.dcr_pending_ttl_sec":    "SUZUMEMCP_OAUTH_DCR_PENDING_TTL_SEC",
		"oauth.cimd_enabled":           "SUZUMEMCP_OAUTH_CIMD_ENABLED",
		"oauth.access_token_ttl_sec":   "SUZUMEMCP_OAUTH_ACCESS_TOKEN_TTL_SEC",
		"oauth.auth_code_ttl_sec":      "SUZUMEMCP_OAUTH_AUTH_CODE_TTL_SEC",
		"oauth.code_ttl_sec":           "SUZUMEMCP_OAUTH_CODE_TTL_SEC",
		"console.access_token_ttl_sec": "SUZUMEMCP_CONSOLE_ACCESS_TOKEN_TTL_SEC",
		"console.session_idle_ttl_sec": "SUZUMEMCP_CONSOLE_SESSION_IDLE_TTL_SEC",
		"console.session_max_ttl_sec":  "SUZUMEMCP_CONSOLE_SESSION_MAX_TTL_SEC",
		"console.reauth_ttl_sec":       "SUZUMEMCP_CONSOLE_REAUTH_TTL_SEC",
		"console.mfa":                  "SUZUMEMCP_CONSOLE_MFA",
		"console.allowed_origins":      "SUZUMEMCP_CONSOLE_ALLOWED_ORIGINS",
		"console.refresh_rotation":     "SUZUMEMCP_CONSOLE_REFRESH_ROTATION",
		"console.socket_path":          "SUZUMEMCP_CONSOLE_SOCKET_PATH",
		"mcp.static_bearer_enabled":    "SUZUMEMCP_MCP_STATIC_BEARER_ENABLED",
		"mcp.ai_tools_enabled":         "SUZUMEMCP_MCP_AI_TOOLS_ENABLED",
		"mcp.tool_timeout_sec":         "SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC",
		"api.events_long_poll_sec":     "SUZUMEMCP_API_EVENTS_LONG_POLL_SEC",
		"api.uploads_enabled":          "SUZUMEMCP_API_UPLOADS_ENABLED",
		"files.share_enabled":          "SUZUMEMCP_FILES_SHARE_ENABLED",
		"files.webdav_enabled":         "SUZUMEMCP_FILES_WEBDAV_ENABLED",
		"limits.storage_max_bytes":     "SUZUMEMCP_LIMITS_STORAGE_MAX_BYTES",
		"limits.content_max_bytes":     "SUZUMEMCP_LIMITS_CONTENT_MAX_BYTES",
		"limits.chunk_max_bytes":       "SUZUMEMCP_LIMITS_CHUNK_MAX_BYTES",
		"pre_signature_body_max_bytes": "SUZUMEMCP_PRE_SIGNATURE_BODY_MAX_BYTES",
		"public_url":                   "SUZUMEMCP_PUBLIC_URL",
		"trusted_proxies":              "SUZUMEMCP_TRUSTED_PROXIES",
		"data_dir":                     "SUZUMEMCP_DATA_DIR",
		"master_key_path":              "SUZUMEMCP_MASTER_KEY_PATH",
	}
	if len(want) != len(specs) {
		t.Fatalf("env name table has %d entries, specs has %d", len(want), len(specs))
	}
	seen := map[string]string{}
	for key := range specs {
		w, ok := want[key]
		if !ok {
			t.Errorf("spec %q missing from env name table", key)
			continue
		}
		if got := envNameFor(key); got != w {
			t.Errorf("envNameFor(%q) = %q, want %q", key, got, w)
		}
		if prev, dup := seen[w]; dup {
			t.Errorf("env name %q used by both %q and %q", w, prev, key)
		}
		seen[w] = key
	}
}

func TestEnvValuesParse(t *testing.T) {
	env := map[string]string{
		"SUZUMEMCP_EXPERIMENTAL_ENABLED":         "true",
		"SUZUMEMCP_EXPERIMENTAL_FEATURES":        "foo=true,bar=false,plain",
		"SUZUMEMCP_OAUTH_DCR_MODE":               "initial_access_token",
		"SUZUMEMCP_OAUTH_CIMD_ENABLED":           "false",
		"SUZUMEMCP_OAUTH_CODE_TTL_SEC":           "650",
		"SUZUMEMCP_CONSOLE_ACCESS_TOKEN_TTL_SEC": " 750 ",
		"SUZUMEMCP_CONSOLE_MFA":                  "totp",
		"SUZUMEMCP_CONSOLE_ALLOWED_ORIGINS":      "https://A.example/, http://localhost:5173",
		"SUZUMEMCP_MCP_AI_TOOLS_ENABLED":         "true",
		"SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC":         "120",
		"SUZUMEMCP_API_EVENTS_LONG_POLL_SEC":     "45",
		"SUZUMEMCP_FILES_SHARE_ENABLED":          "false",
		"SUZUMEMCP_LIMITS_CHUNK_MAX_BYTES":       "1000",
		"SUZUMEMCP_PRE_SIGNATURE_BODY_MAX_BYTES": "1024",
		"SUZUMEMCP_PUBLIC_URL":                   "https://Env.Example/",
		"SUZUMEMCP_TRUSTED_PROXIES":              "10.0.0.0/8, 192.168.1.0/24",
		"SUZUMEMCP_DATA_DIR":                     "/srv/env-data/",
		"SUZUMEMCP_MASTER_KEY_PATH":              "/srv/keys/master.key",
		"SUZUMEMCP_CONSOLE_REFRESH_ROTATION":     "false",
		"SUZUMEMCP_LIMITS_STORAGE_MAX_BYTES":     "5000",
		"SUZUMEMCP_LIMITS_CONTENT_MAX_BYTES":     "2000",
	}
	lookup := func(name string) (string, bool) { v, ok := env[name]; return v, ok }
	cfg, err := Load(Options{LookupEnv: lookup})
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if !cfg.Experimental.Enabled {
		t.Errorf("experimental.enabled = false")
	}
	if got := cfg.FeatureView().RequestedFeatures(); !reflect.DeepEqual(got, map[string]bool{"foo": true, "bar": false, "plain": true}) {
		t.Errorf("features = %v", got)
	}
	if cfg.OAuth.DCRMode != "initial_access_token" || cfg.OAuth.CIMDEnabled || cfg.OAuth.CodeTTLSec != 650 {
		t.Errorf("OAuth = %+v", cfg.OAuth)
	}
	if cfg.Console.AccessTokenTTLSec != 750 || cfg.Console.MFA != "totp" || cfg.Console.RefreshRotation {
		t.Errorf("Console = %+v", cfg.Console)
	}
	if !reflect.DeepEqual(cfg.Console.AllowedOrigins, []string{"https://a.example", "http://localhost:5173"}) {
		t.Errorf("allowed_origins = %v", cfg.Console.AllowedOrigins)
	}
	if !cfg.MCP.AIToolsEnabled || cfg.MCP.ToolTimeoutSec != 120 || cfg.API.EventsLongPollSec != 45 || cfg.Files.ShareEnabled {
		t.Errorf("MCP/API/Files wrong: %+v %+v %+v", cfg.MCP, cfg.API, cfg.Files)
	}
	if cfg.Limits.ChunkMaxBytes != 1000 || cfg.Limits.ContentMaxBytes != 2000 || cfg.Limits.StorageMaxBytes != 5000 {
		t.Errorf("Limits = %+v", cfg.Limits)
	}
	if cfg.PreSignatureBodyMaxBytes != 1024 || cfg.PublicURL != "https://env.example" {
		t.Errorf("pre/public wrong: %d %q", cfg.PreSignatureBodyMaxBytes, cfg.PublicURL)
	}
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"10.0.0.0/8", "192.168.1.0/24"}) {
		t.Errorf("trusted_proxies = %v", cfg.TrustedProxies)
	}
	if cfg.DataDir != "/srv/env-data" || cfg.MasterKeyPath != "/srv/keys/master.key" {
		t.Errorf("paths = %q %q", cfg.DataDir, cfg.MasterKeyPath)
	}
}

func TestEnvValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantSub string
		leak    string
	}{
		{"bad int", map[string]string{"SUZUMEMCP_CONSOLE_ACCESS_TOKEN_TTL_SEC": "DUMMYSECRET_ENV_INT"}, "SUZUMEMCP_CONSOLE_ACCESS_TOKEN_TTL_SEC", "DUMMYSECRET_ENV_INT"},
		{"mcp tool timeout non-integer", map[string]string{"SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC": "DUMMYSECRET_TOOL_TIMEOUT"}, "SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC", "DUMMYSECRET_TOOL_TIMEOUT"},
		{"mcp tool timeout out of range", map[string]string{"SUZUMEMCP_MCP_TOOL_TIMEOUT_SEC": "301"}, "mcp.tool_timeout_sec", ""},
		{"bad bool", map[string]string{"SUZUMEMCP_EXPERIMENTAL_ENABLED": "DUMMYSECRET_ENV_BOOL"}, "SUZUMEMCP_EXPERIMENTAL_ENABLED", "DUMMYSECRET_ENV_BOOL"},
		{"bad feature value", map[string]string{"SUZUMEMCP_EXPERIMENTAL_FEATURES": "foo=DUMMYSECRET_ENV_FEAT"}, "SUZUMEMCP_EXPERIMENTAL_FEATURES", "DUMMYSECRET_ENV_FEAT"},
		{"bad feature name", map[string]string{"SUZUMEMCP_EXPERIMENTAL_FEATURES": "bad name!"}, "SUZUMEMCP_EXPERIMENTAL_FEATURES", "bad name!"},
		{"out of range", map[string]string{"SUZUMEMCP_CONSOLE_ACCESS_TOKEN_TTL_SEC": "9999"}, "console.access_token_ttl_sec", ""},
		{"bad public url", map[string]string{"SUZUMEMCP_PUBLIC_URL": "http://DUMMYSECRET_ENV_URL.example"}, "public_url", "DUMMYSECRET_ENV_URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(name string) (string, bool) { v, ok := tc.env[name]; return v, ok }
			_, err := Load(Options{LookupEnv: lookup})
			typed := requireConfigError(t, err)
			if !strings.Contains(typed.Detail, tc.wantSub) {
				t.Errorf("detail = %q, want %q", typed.Detail, tc.wantSub)
			}
			if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
				t.Errorf("error leaked env value: %q", err.Error())
			}
		})
	}
}

func TestFlagOverrides(t *testing.T) {
	path := writeConfigFile(t, `public_url = "https://file.example"`)
	env := map[string]string{"SUZUMEMCP_CONSOLE_REAUTH_TTL_SEC": "100"}
	lookup := func(name string) (string, bool) { v, ok := env[name]; return v, ok }

	cfg, err := Load(Options{
		ConfigPath: path,
		LookupEnv:  lookup,
		Flags: map[string]string{
			"public_url":                   "https://CLI.Example/",
			"console.reauth_ttl_sec":       "200",
			"experimental.enabled":         "true",
			"experimental.features":        "foo,bar=false",
			"trusted_proxies":              "10.0.0.0/8, 192.168.0.0/16",
			"console.allowed_origins":      "https://x.example/",
			"api.events_long_poll_sec":     "20",
			"mcp.ai_tools_enabled":         "true",
			"data_dir":                     "/tmp/flag-data/",
			"master_key_path":              "/tmp/flag-master.key",
			"pre_signature_body_max_bytes": "4096",
		},
	})
	if err != nil {
		t.Fatalf("Load flags: %v", err)
	}
	if cfg.PublicURL != "https://cli.example" {
		t.Errorf("public_url = %q", cfg.PublicURL)
	}
	if cfg.Console.ReauthTTLSec != 200 {
		t.Errorf("reauth = %d, want flag 200 over env 100", cfg.Console.ReauthTTLSec)
	}
	if !cfg.FeatureView().IsEnabled("foo") || cfg.FeatureView().IsEnabled("bar") {
		t.Errorf("features = %v", cfg.FeatureView().RequestedFeatures())
	}
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Errorf("trusted_proxies = %v", cfg.TrustedProxies)
	}
	if !reflect.DeepEqual(cfg.Console.AllowedOrigins, []string{"https://x.example"}) {
		t.Errorf("allowed_origins = %v", cfg.Console.AllowedOrigins)
	}
	if cfg.API.EventsLongPollSec != 20 || !cfg.MCP.AIToolsEnabled || cfg.DataDir != "/tmp/flag-data" ||
		cfg.MasterKeyPath != "/tmp/flag-master.key" || cfg.PreSignatureBodyMaxBytes != 4096 {
		t.Errorf("flag overrides wrong: %+v", cfg)
	}

	for _, tc := range []struct {
		name  string
		flags map[string]string
		leak  string
	}{
		{"unknown key", map[string]string{"oauth.nope": "true"}, ""},
		{"bad int", map[string]string{"console.access_token_ttl_sec": "DUMMYSECRET_FLAG_INT"}, "DUMMYSECRET_FLAG_INT"},
		{"bad bool", map[string]string{"experimental.enabled": "DUMMYSECRET_FLAG_BOOL"}, "DUMMYSECRET_FLAG_BOOL"},
		{"bad feature list", map[string]string{"experimental.features": "foo=DUMMYSECRET_FLAG_FEAT"}, "DUMMYSECRET_FLAG_FEAT"},
		{"out of range", map[string]string{"console.access_token_ttl_sec": "5"}, ""},
		{"bad url", map[string]string{"public_url": "ftp://DUMMYSECRET_FLAG_URL"}, "DUMMYSECRET_FLAG_URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(Options{LookupEnv: noEnv, Flags: tc.flags})
			requireConfigError(t, err)
			if tc.leak != "" && strings.Contains(err.Error(), tc.leak) {
				t.Errorf("error leaked flag value: %q", err.Error())
			}
		})
	}
}

func TestConfigPathResolution(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.toml")
	pathB := filepath.Join(dir, "b.toml")
	if err := os.WriteFile(pathA, []byte(`public_url = "https://a.example"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, []byte(`public_url = "https://b.example"`), 0o600); err != nil {
		t.Fatal(err)
	}

	// SUZUMEMCP_CONFIG is used when --config (Options.ConfigPath) is empty.
	lookupA := func(name string) (string, bool) {
		if name == "SUZUMEMCP_CONFIG" {
			return pathA, true
		}
		return "", false
	}
	cfg, err := Load(Options{LookupEnv: lookupA})
	if err != nil || cfg.PublicURL != "https://a.example" {
		t.Fatalf("SUZUMEMCP_CONFIG: cfg=%v err=%v", cfg, err)
	}

	// --config (ConfigPath) wins over SUZUMEMCP_CONFIG.
	cfg, err = Load(Options{ConfigPath: pathB, LookupEnv: lookupA})
	if err != nil || cfg.PublicURL != "https://b.example" {
		t.Fatalf("ConfigPath over env: cfg=%v err=%v", cfg, err)
	}

	// An explicit missing file is CO_CFG101.
	missing := filepath.Join(dir, "missing.toml")
	_, err = Load(Options{ConfigPath: missing, LookupEnv: noEnv})
	typed := requireConfigError(t, err)
	if !strings.Contains(typed.Detail, "does not exist") || !strings.Contains(typed.Detail, missing) {
		t.Errorf("missing explicit file detail = %q", typed.Detail)
	}
	lookupMissing := func(name string) (string, bool) {
		if name == "SUZUMEMCP_CONFIG" {
			return missing, true
		}
		return "", false
	}
	_, err = Load(Options{LookupEnv: lookupMissing})
	requireConfigError(t, err)

	// A directory is not a valid config file.
	_, err = Load(Options{ConfigPath: dir, LookupEnv: noEnv})
	typed = requireConfigError(t, err)
	if !strings.Contains(typed.Detail, "is a directory") {
		t.Errorf("directory detail = %q", typed.Detail)
	}

	// An oversized config file is rejected before parsing.
	big := filepath.Join(dir, "big.toml")
	if err := os.WriteFile(big, []byte(strings.Repeat("#", maxConfigFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(Options{ConfigPath: big, LookupEnv: noEnv})
	typed = requireConfigError(t, err)
	if !strings.Contains(typed.Detail, "too large") {
		t.Errorf("oversized detail = %q", typed.Detail)
	}

	// Empty SUZUMEMCP_CONFIG is ignored (defaults apply).
	lookupEmpty := func(name string) (string, bool) {
		if name == "SUZUMEMCP_CONFIG" {
			return "", true
		}
		return "", false
	}
	cfg, err = Load(Options{LookupEnv: lookupEmpty})
	if err != nil || cfg.PublicURL != "" {
		t.Fatalf("empty SUZUMEMCP_CONFIG: cfg=%v err=%v", cfg, err)
	}
}

// TestSecretsNeverLeakInErrors covers the acceptance criterion that failure
// logs never carry secret values: values from the file, the environment, flags
// and the master key file itself must never appear in an error message.
func TestSecretsNeverLeakInErrors(t *testing.T) {
	// A master key file whose contents must never be read or echoed by the
	// config loader.
	keyPath := filepath.Join(t.TempDir(), "master.key")
	const keyContent = "MASTERKEYFILE_SECRET_CONTENT"
	if err := os.WriteFile(keyPath, []byte(keyContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		content string
		env     map[string]string
		flags   map[string]string
		secrets []string
	}{
		{
			name:    "unknown key value",
			content: "unknown_secret_key = \"DUMMYSECRET_UNKNOWN\"",
			secrets: []string{"DUMMYSECRET_UNKNOWN"},
		},
		{
			name:    "invalid enum value",
			content: `oauth.dcr_mode = "DUMMYSECRET_ENUM"`,
			secrets: []string{"DUMMYSECRET_ENUM"},
		},
		{
			name:    "invalid public url with credentials",
			content: `public_url = "https://user:DUMMYSECRET_URL@example.com"`,
			secrets: []string{"DUMMYSECRET_URL"},
		},
		{
			name:    "wrong type value",
			content: `limits.chunk_max_bytes = "DUMMYSECRET_TYPE"`,
			secrets: []string{"DUMMYSECRET_TYPE"},
		},
		{
			name:    "unterminated string in file",
			content: `public_url = "unterminated DUMMYSECRET_PARSE`,
			secrets: []string{"DUMMYSECRET_PARSE"},
		},
		{
			name:    "invalid escape in file",
			content: `public_url = "DUMMYSECRET_ESC\q"`,
			secrets: []string{"DUMMYSECRET_ESC"},
		},
		{
			name:    "duplicate key line",
			content: "public_url = \"https://a.example\"\npublic_url = \"DUMMYSECRET_DUP\"",
			secrets: []string{"DUMMYSECRET_DUP"},
		},
		{
			name:    "invalid origin value",
			content: `console.allowed_origins = ["https://DUMMYSECRET_ORIGIN.example/path"]`,
			secrets: []string{"DUMMYSECRET_ORIGIN"},
		},
		{
			name:    "invalid CIDR value",
			content: `trusted_proxies = ["DUMMYSECRET_CIDR"]`,
			secrets: []string{"DUMMYSECRET_CIDR"},
		},
		{
			name:    "invalid data_dir value",
			content: `data_dir = "DUMMYSECRET_PATH"`,
			secrets: []string{"DUMMYSECRET_PATH"},
		},
		{
			name:    "out of range value",
			content: "console.access_token_ttl_sec = 999999",
			secrets: []string{"999999"},
		},
		{
			name:    "master key file contents never read or echoed",
			content: "master_key_path = \"" + keyPath + "\"\noauth.dcr_mode = \"DUMMYSECRET_MASTER\"",
			secrets: []string{keyContent, "DUMMYSECRET_MASTER"},
		},
		{
			name:    "env secret",
			content: "",
			env:     map[string]string{"SUZUMEMCP_OAUTH_DCR_MODE": "DUMMYSECRET_ENV"},
			secrets: []string{"DUMMYSECRET_ENV"},
		},
		{
			name:    "flag secret",
			content: "",
			flags:   map[string]string{"console.access_token_ttl_sec": "DUMMYSECRET_FLAG"},
			secrets: []string{"DUMMYSECRET_FLAG"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, tc.content)
			lookup := noEnv
			if tc.env != nil {
				env := tc.env
				lookup = func(name string) (string, bool) { v, ok := env[name]; return v, ok }
			}
			_, err := Load(Options{ConfigPath: path, Flags: tc.flags, LookupEnv: lookup})
			requireConfigError(t, err)
			msg := err.Error()
			for _, secret := range tc.secrets {
				if strings.Contains(msg, secret) {
					t.Errorf("error leaked secret %q: %s", secret, msg)
				}
			}
		})
	}
}

func TestFeatureViewActivation(t *testing.T) {
	// Master OFF (explicit): stored toggles stay true, effective is false.
	off := mustLoad(t, `
[experimental]
enabled = false

[experimental.features]
foo = true
"dev.tool" = true
off = false
`)
	if !off.Experimental.Features["foo"] || !off.Experimental.Features["dev.tool"] {
		t.Errorf("stored feature values lost: %v", off.Experimental.Features)
	}
	view := off.FeatureView()
	if view.MasterEnabled() {
		t.Errorf("MasterEnabled = true, want false")
	}
	if view.IsEnabled("foo") || view.IsEnabled("dev.tool") {
		t.Errorf("IsEnabled = true while master is off")
	}
	if !view.Requested("foo") || !view.Requested("dev.tool") || view.Requested("off") {
		t.Errorf("Requested wrong: %v", view.RequestedFeatures())
	}
	if got := view.EffectiveFeatures(); got == nil || len(got) != 0 {
		t.Errorf("EffectiveFeatures = %#v, want empty non-nil slice", got)
	}
	if got := view.RequestedFeatures(); !reflect.DeepEqual(got, map[string]bool{"foo": true, "dev.tool": true, "off": false}) {
		t.Errorf("RequestedFeatures = %v", got)
	}

	// Master OFF by default with a toggle set to true is still ineffective.
	def := mustLoad(t, `
[experimental.features]
foo = true
`)
	if def.Experimental.Enabled {
		t.Fatalf("default experimental.enabled = true")
	}
	if def.FeatureView().IsEnabled("foo") {
		t.Errorf("IsEnabled(foo) = true while default master is off")
	}
	if !def.FeatureView().Requested("foo") {
		t.Errorf("stored foo toggle lost")
	}

	// Master ON: only individual toggles set to true are effective.
	on := mustLoad(t, `
[experimental]
enabled = true

[experimental.features]
foo = true
bar = false
`)
	v := on.FeatureView()
	if !v.MasterEnabled() {
		t.Errorf("MasterEnabled = false, want true")
	}
	if !v.IsEnabled("foo") {
		t.Errorf("IsEnabled(foo) = false, want true")
	}
	if v.IsEnabled("bar") {
		t.Errorf("IsEnabled(bar) = true, want false")
	}
	if v.IsEnabled("missing") {
		t.Errorf("IsEnabled(missing) = true, want false")
	}
	if got := v.EffectiveFeatures(); !reflect.DeepEqual(got, []string{"foo"}) {
		t.Errorf("EffectiveFeatures = %v, want [foo]", got)
	}

	// Master ON with no toggles: nothing effective.
	onEmpty := mustLoad(t, `experimental.enabled = true`)
	if onEmpty.FeatureView().IsEnabled("foo") {
		t.Errorf("IsEnabled(foo) with no toggles = true")
	}
	if got := onEmpty.FeatureView().EffectiveFeatures(); len(got) != 0 {
		t.Errorf("EffectiveFeatures = %v, want empty", got)
	}
}

func TestFeatureViewImmutabilityAndNilSafety(t *testing.T) {
	cfg := mustLoad(t, `
experimental.enabled = true
[experimental.features]
foo = true
`)
	view := cfg.FeatureView()
	if !view.IsEnabled("foo") {
		t.Fatalf("setup: foo not enabled")
	}
	// Mutating the returned copy must not change the view.
	req := view.RequestedFeatures()
	req["foo"] = false
	req["evil"] = true
	if !view.IsEnabled("foo") || view.IsEnabled("evil") {
		t.Errorf("RequestedFeatures returned an alias of the internal map")
	}
	// Mutating the Config.Experimental.Features map after Load must not change the view.
	cfg.Experimental.Features["foo"] = false
	if !view.IsEnabled("foo") {
		t.Errorf("FeatureView aliases Experimental.Features")
	}
	// A zero Config trusts nobody and enables nothing.
	zero := &Config{}
	if zero.FeatureView().IsEnabled("foo") || zero.FeatureView().MasterEnabled() {
		t.Errorf("zero Config FeatureView enabled something")
	}
	if zero.ProxyTrust().TrustsAny() {
		t.Errorf("zero Config ProxyTrust trusts someone")
	}
	var nilCfg *Config
	if nilCfg.FeatureView().IsEnabled("foo") || nilCfg.ProxyTrust().TrustsAny() {
		t.Errorf("nil Config enabled or trusted something")
	}
	var nilView *FeatureView
	if nilView.IsEnabled("foo") || nilView.MasterEnabled() || nilView.Requested("foo") {
		t.Errorf("nil FeatureView returned true")
	}
	if got := nilView.EffectiveFeatures(); len(got) != 0 {
		t.Errorf("nil FeatureView EffectiveFeatures = %v", got)
	}
	if got := nilView.RequestedFeatures(); len(got) != 0 {
		t.Errorf("nil FeatureView RequestedFeatures = %v", got)
	}
}

func TestHugeConfigStringDoesNotLeakViaErrorDetail(t *testing.T) {
	// No code path in config logs; the only observable text is the error. This
	// guards against accidentally embedding the source line in parse errors.
	const secret = "DUMMYSECRET_VERY_LONG_" + "0123456789"
	src := "public_url = \"https://example.com\" # " + secret + "\nkey = @"
	_, err := loadContent(t, src)
	requireConfigError(t, err)
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaked comment text: %q", err.Error())
	}
}

func TestConsoleSocketPathValidation(t *testing.T) {
	cfg := mustLoad(t, `console.socket_path = "/run/custom/console.sock"`)
	if cfg.Console.SocketPath != "/run/custom/console.sock" {
		t.Errorf("console.socket_path = %q", cfg.Console.SocketPath)
	}
	// The flag override uses the same key.
	cfg = mustLoadWithFlags(t, "", map[string]string{"console.socket_path": "/run/x/c.sock"})
	if cfg.Console.SocketPath != "/run/x/c.sock" {
		t.Errorf("flag console.socket_path = %q", cfg.Console.SocketPath)
	}
	bad := []struct {
		content string
		want    string
	}{
		{`console.socket_path = "relative.sock"`, "absolute"},
		{`console.socket_path = "/run/../etc/console.sock"`, "traversal"},
		{`console.socket_path = "/` + strings.Repeat("a", 120) + `/c.sock"`, "at most 107"},
		{`console.socket_path = "/run/console sock"`, "whitespace"},
		{`console.socket_path = ""`, "absolute"},
	}
	for _, tc := range bad {
		_, err := loadContent(t, tc.content)
		typed := requireConfigError(t, err)
		if !strings.Contains(typed.Detail, "console.socket_path") || !strings.Contains(typed.Detail, tc.want) {
			t.Errorf("%s: detail = %q, want console.socket_path and %q", tc.content, typed.Detail, tc.want)
		}
	}
}

func TestServerListenAndTLSSettings(t *testing.T) {
	// Defaults: loopback plaintext listener, no TLS files.
	cfg := Default()
	if cfg.Server.Listen != "127.0.0.1:8080" || cfg.Server.TLSCert != "" || cfg.Server.TLSKey != "" {
		t.Fatalf("server defaults = %+v", cfg.Server)
	}

	// [server] listen / tls_cert / tls_key from config.toml.
	cfg = mustLoad(t, `
[server]
listen = "127.0.0.1:8443"
tls_cert = "/etc/suzumemcp/tls/cert.pem"
tls_key = "/etc/suzumemcp/tls/key.pem"
`)
	if cfg.Server.Listen != "127.0.0.1:8443" || cfg.Server.TLSCert != "/etc/suzumemcp/tls/cert.pem" || cfg.Server.TLSKey != "/etc/suzumemcp/tls/key.pem" {
		t.Errorf("server from file = %+v", cfg.Server)
	}

	// Environment and flag layers override the file; the canonical form is
	// kept (ephemeral port 0 and wildcard host are accepted).
	env := map[string]string{
		"SUZUMEMCP_SERVER_LISTEN": "127.0.0.1:0",
	}
	path := writeConfigFile(t, "[server]\nlisten = \"127.0.0.1:8443\"\n")
	cfg, err := Load(Options{ConfigPath: path, LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
	if err != nil {
		t.Fatalf("Load with server.listen env: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1:0" {
		t.Errorf("server.listen from env = %q, want 127.0.0.1:0", cfg.Server.Listen)
	}
	cfg, err = Load(Options{LookupEnv: noEnv, Flags: map[string]string{"server.listen": "[::1]:9443"}})
	if err != nil {
		t.Fatalf("Load with server.listen flag: %v", err)
	}
	if cfg.Server.Listen != "[::1]:9443" {
		t.Errorf("server.listen from flag = %q, want [::1]:9443", cfg.Server.Listen)
	}
	cfg = mustLoad(t, "[server]\nlisten = \":9090\"\n")
	if cfg.Server.Listen != ":9090" {
		t.Errorf("wildcard listen = %q, want :9090", cfg.Server.Listen)
	}
}

func TestServerInvalidSettingsAreCOCFG101(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"missing port", "[server]\nlisten = \"127.0.0.1\"\n", `"server.listen"`},
		{"port out of range", "[server]\nlisten = \"127.0.0.1:70000\"\n", `"server.listen"`},
		{"non numeric port", "[server]\nlisten = \"127.0.0.1:http\"\n", `"server.listen"`},
		{"empty listen", "[server]\nlisten = \"\"\n", `"server.listen"`},
		{"tls_cert only", "[server]\ntls_cert = \"/etc/suzumemcp/cert.pem\"\n", `server.tls_cert`},
		{"tls_key only", "[server]\ntls_key = \"/etc/suzumemcp/key.pem\"\n", `server.tls_key`},
		{"relative tls_cert", "[server]\ntls_cert = \"cert.pem\"\ntls_key = \"/etc/suzumemcp/key.pem\"\n", `"server.tls_cert"`},
		{"unknown server key", "[server]\nport = 8080\n", `"server.port"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadContent(t, tc.content)
			typed := requireConfigError(t, err)
			if !strings.Contains(typed.Detail, tc.want) {
				t.Errorf("detail = %q, want mention of %s", typed.Detail, tc.want)
			}
		})
	}
}
