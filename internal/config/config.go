package config

import (
	stderrors "errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
)

// Defaults and limits fixed by the SuzumeMCP正本 docs
// (docs/structured/limits-and-ttls.json, docs/suzumemcp-profile-schema-draft.json,
// docs/suzumemcp-server-implementation-plan.md §3 PR-02).
const (
	// DefaultConfigPath is read when neither --config nor SUZUMEMCP_CONFIG is set.
	// A missing file at this implicit location is fine (defaults apply).
	DefaultConfigPath = "/etc/suzumemcp/config.toml"

	// DefaultDataDir is the runtime data directory (<data_dir>/suzumemcp.db, blobs/, tmp/).
	DefaultDataDir = "/var/lib/suzumemcp"
	// DefaultMasterKeyPath is the KEK file location (0600, outside the DB).
	DefaultMasterKeyPath = "/etc/suzumemcp/master.key"
	// DefaultConsoleSocketPath is the local Console Unix domain socket
	// (PR-09: mode 0600, owner suzumemcp, directory /run/suzumemcp 0750).
	DefaultConsoleSocketPath = "/run/suzumemcp/console.sock"
	// DefaultServerListen is the default HTTP listen address ([server] listen):
	// loopback plaintext behind a TLS-terminating reverse proxy.
	DefaultServerListen = "127.0.0.1:8080"
	// MaxSocketPathBytes is the longest accepted Unix socket path (Linux
	// sockaddr_un.sun_path is 108 bytes including the trailing NUL).
	MaxSocketPathBytes = 107

	// DefaultStorageMaxBytes is the 10 GiB CAS quota default (meta.example.json).
	DefaultStorageMaxBytes int64 = 10737418240
	// DefaultContentMaxBytes is the 1 GiB per-content default.
	DefaultContentMaxBytes int64 = 1073741824
	// DefaultChunkMaxBytes is the 8 MiB chunk default.
	DefaultChunkMaxBytes int64 = 8388608
	// DefaultPreSignatureBodyMaxBytes is the 64 KiB pre-signature body limit.
	DefaultPreSignatureBodyMaxBytes int64 = 65536
	// MaxPreSignatureBodyMaxBytes is the 1 MiB cap of the pre-signature body limit.
	MaxPreSignatureBodyMaxBytes int64 = 1048576

	// DefaultEventsLongPollSec is the /api/v0/events long-poll wait default.
	DefaultEventsLongPollSec int64 = 30
	// MaxEventsLongPollSec is the configured maximum of api.events_long_poll_sec.
	MaxEventsLongPollSec int64 = 60

	// DefaultMCPToolTimeoutSec is the MCP tools/call deadline default. It is
	// intentionally above MaxEventsLongPollSec (60s) so a normal long-poll
	// response (briefing and friends) is never cut short.
	DefaultMCPToolTimeoutSec int64 = 90
	// MinMCPToolTimeoutSec and MaxMCPToolTimeoutSec bound mcp.tool_timeout_sec.
	MinMCPToolTimeoutSec int64 = 1
	MaxMCPToolTimeoutSec int64 = 300

	// Console session / token TTL defaults and documented bounds.
	DefaultConsoleAccessTokenTTLSec int64 = 600
	MinConsoleAccessTokenTTLSec     int64 = 300
	MaxConsoleAccessTokenTTLSec     int64 = 900

	DefaultConsoleSessionIdleTTLSec int64 = 43200
	MinConsoleSessionIdleTTLSec     int64 = 300
	MaxConsoleSessionIdleTTLSec     int64 = 86400

	DefaultConsoleSessionMaxTTLSec int64 = 86400
	MinConsoleSessionMaxTTLSec     int64 = 300
	MaxConsoleSessionMaxTTLSec     int64 = 604800

	DefaultConsoleReauthTTLSec int64 = 300
	MinConsoleReauthTTLSec     int64 = 60
	MaxConsoleReauthTTLSec     int64 = 300

	// OAuth defaults.
	DefaultOAuthDCRPendingTTLSec  int64 = 86400
	DefaultOAuthAccessTokenTTLSec int64 = 3600
	DefaultOAuthAuthCodeTTLSec    int64 = 60
	DefaultOAuthCodeTTLSec        int64 = 600
)

// Enum values accepted by the configuration.
const (
	DCRDisabled           = "disabled"
	DCRApprovalRequired   = "approval_required"
	DCROpen               = "open"
	DCRInitialAccessToken = "initial_access_token"

	MFAWebAuthn = "webauthn"
	MFATOTP     = "totp"
)

// maxConfigFileBytes caps config.toml so a mistaken path to a huge file cannot
// exhaust memory before validation starts.
const maxConfigFileBytes = 1 << 20

// Config is the fully resolved, validated SuzumeMCP configuration.
//
// It is immutable once Load returns it: the FeatureView and ProxyTrust built at
// load time are the only supported ways to ask "is this feature enabled?" and
// "which proxies are trusted?".
type Config struct {
	Server       Server
	Experimental Experimental
	OAuth        OAuth
	Console      Console
	MCP          MCP
	API          API
	Files        Files
	Limits       Limits

	PreSignatureBodyMaxBytes int64

	PublicURL      string
	TrustedProxies []string
	DataDir        string
	MasterKeyPath  string

	view       *FeatureView
	proxyTrust *platform.ProxyTrust
}

// Server holds the TCP HTTP listener configuration ([server] in config.toml).
//   - Listen is host:port (default 127.0.0.1:8080, loopback plaintext behind
//     a TLS-terminating reverse proxy).
//   - TLSCert and TLSKey are optional PEM file paths; when both are set serve
//     terminates TLS directly. Setting only one of them is CO_CFG101.
type Server struct {
	Listen  string
	TLSCert string
	TLSKey  string
}

// Experimental holds the two-stage feature gate inputs. Features keeps the
// individual toggles exactly as configured (stored); whether a toggle is
// effective is decided solely by FeatureView.IsEnabled.
type Experimental struct {
	Enabled  bool
	Features map[string]bool
}

// OAuth holds the OAuth configuration.
type OAuth struct {
	DCRMode           string
	DCRPendingTTLSec  int64
	CIMDEnabled       bool
	AccessTokenTTLSec int64
	AuthCodeTTLSec    int64
	CodeTTLSec        int64
}

// Console holds the Console profile configuration.
type Console struct {
	AccessTokenTTLSec int64
	SessionIdleTTLSec int64
	SessionMaxTTLSec  int64
	ReauthTTLSec      int64
	MFA               string
	AllowedOrigins    []string
	RefreshRotation   bool
	SocketPath        string
}

// MCP holds the MCP profile configuration.
type MCP struct {
	StaticBearerEnabled bool
	AIToolsEnabled      bool
	// ToolTimeoutSec is the deadline (seconds) of one MCP tools/call
	// execution. Exceeding it returns result.isError: true with MC_TOL901.
	ToolTimeoutSec int64
}

// API holds the API profile configuration.
type API struct {
	EventsLongPollSec int64
	UploadsEnabled    bool
}

// Files holds the file-sharing configuration.
type Files struct {
	ShareEnabled  bool
	WebDAVEnabled bool
}

// Limits holds the storage and content limits.
type Limits struct {
	StorageMaxBytes int64
	ContentMaxBytes int64
	ChunkMaxBytes   int64
}

// Options controls Load. The precedence is Flags > environment > file > default.
type Options struct {
	// ConfigPath is the --config flag value. When empty, SUZUMEMCP_CONFIG is
	// consulted, then DefaultConfigPath. A missing implicit default file is not
	// an error; a missing explicit file is CO_CFG101.
	ConfigPath string
	// Flags holds raw command-line overrides keyed by canonical config key
	// (for example "public_url" or "console.access_token_ttl_sec").
	Flags map[string]string
	// LookupEnv defaults to os.LookupEnv.
	LookupEnv func(string) (string, bool)
}

type valueKind int

const (
	kindBool valueKind = iota + 1
	kindInt
	kindString
	kindStringList
	kindBoolMap
)

type keySpec struct {
	kind valueKind
}

// specs is the closed set of configuration keys. Any key not listed here is
// rejected as CO_CFG101 (unknown key).
var specs = map[string]keySpec{
	"server.listen":                {kindString},
	"server.tls_cert":              {kindString},
	"server.tls_key":               {kindString},
	"experimental.enabled":         {kindBool},
	"experimental.features":        {kindBoolMap},
	"oauth.dcr_mode":               {kindString},
	"oauth.dcr_pending_ttl_sec":    {kindInt},
	"oauth.cimd_enabled":           {kindBool},
	"oauth.access_token_ttl_sec":   {kindInt},
	"oauth.auth_code_ttl_sec":      {kindInt},
	"oauth.code_ttl_sec":           {kindInt},
	"console.access_token_ttl_sec": {kindInt},
	"console.session_idle_ttl_sec": {kindInt},
	"console.session_max_ttl_sec":  {kindInt},
	"console.reauth_ttl_sec":       {kindInt},
	"console.mfa":                  {kindString},
	"console.allowed_origins":      {kindStringList},
	"console.refresh_rotation":     {kindBool},
	"console.socket_path":          {kindString},
	"mcp.static_bearer_enabled":    {kindBool},
	"mcp.ai_tools_enabled":         {kindBool},
	"mcp.tool_timeout_sec":         {kindInt},
	"api.events_long_poll_sec":     {kindInt},
	"api.uploads_enabled":          {kindBool},
	"files.share_enabled":          {kindBool},
	"files.webdav_enabled":         {kindBool},
	"limits.storage_max_bytes":     {kindInt},
	"limits.content_max_bytes":     {kindInt},
	"limits.chunk_max_bytes":       {kindInt},
	"pre_signature_body_max_bytes": {kindInt},
	"public_url":                   {kindString},
	"trusted_proxies":              {kindStringList},
	"data_dir":                     {kindString},
	"master_key_path":              {kindString},
}

// knownTables is the closed set of table paths allowed in config.toml.
var knownTables = map[string]bool{
	"server":                true,
	"experimental":          true,
	"experimental.features": true,
	"oauth":                 true,
	"console":               true,
	"mcp":                   true,
	"api":                   true,
	"files":                 true,
	"limits":                true,
}

var schemaKeys = sortedStringKeys(specs)

// Default returns the configuration with every documented default applied.
func Default() *Config {
	cfg := &Config{
		Server: Server{
			Listen: DefaultServerListen,
		},
		Experimental: Experimental{
			Enabled:  false,
			Features: map[string]bool{},
		},
		OAuth: OAuth{
			DCRMode:           DCRDisabled,
			DCRPendingTTLSec:  DefaultOAuthDCRPendingTTLSec,
			CIMDEnabled:       true,
			AccessTokenTTLSec: DefaultOAuthAccessTokenTTLSec,
			AuthCodeTTLSec:    DefaultOAuthAuthCodeTTLSec,
			CodeTTLSec:        DefaultOAuthCodeTTLSec,
		},
		Console: Console{
			AccessTokenTTLSec: DefaultConsoleAccessTokenTTLSec,
			SessionIdleTTLSec: DefaultConsoleSessionIdleTTLSec,
			SessionMaxTTLSec:  DefaultConsoleSessionMaxTTLSec,
			ReauthTTLSec:      DefaultConsoleReauthTTLSec,
			MFA:               MFAWebAuthn,
			AllowedOrigins:    []string{},
			RefreshRotation:   true,
			SocketPath:        DefaultConsoleSocketPath,
		},
		MCP: MCP{
			StaticBearerEnabled: true,
			AIToolsEnabled:      false,
			ToolTimeoutSec:      DefaultMCPToolTimeoutSec,
		},
		API: API{
			EventsLongPollSec: DefaultEventsLongPollSec,
			UploadsEnabled:    true,
		},
		Files: Files{
			ShareEnabled:  true,
			WebDAVEnabled: true,
		},
		Limits: Limits{
			StorageMaxBytes: DefaultStorageMaxBytes,
			ContentMaxBytes: DefaultContentMaxBytes,
			ChunkMaxBytes:   DefaultChunkMaxBytes,
		},
		PreSignatureBodyMaxBytes: DefaultPreSignatureBodyMaxBytes,
		PublicURL:                "",
		TrustedProxies:           []string{},
		DataDir:                  DefaultDataDir,
		MasterKeyPath:            DefaultMasterKeyPath,
	}
	// Defaults are valid by construction, so finalize cannot fail here.
	if done, err := finalize(cfg); err == nil {
		return done
	}
	// Unreachable; keep a safe empty trust list and closed gate if finalize
	// ever changes.
	cfg.view = newFeatureView(false, nil)
	cfg.proxyTrust = emptyProxyTrust()
	return cfg
}

// Load resolves the configuration with the precedence
// command-line flags > environment variables (SUZUMEMCP_*) > config.toml > defaults.
//
// Every failure is a typed CO_CFG101 (INVALID_CONFIG, HTTP 400) error whose
// detail never contains a configured value.
func Load(opts Options) (*Config, error) {
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}

	path := opts.ConfigPath
	explicit := path != ""
	if path == "" {
		if v, ok := lookup("SUZUMEMCP_CONFIG"); ok && strings.TrimSpace(v) != "" {
			path = strings.TrimSpace(v)
			explicit = true
		}
	}
	if path == "" {
		path = DefaultConfigPath
	}

	merged := map[string]any{}

	// File layer.
	fileVals, err := loadConfigFile(path, explicit)
	if err != nil {
		return nil, err
	}
	for k, v := range fileVals {
		merged[k] = v
	}

	// Environment layer.
	for _, key := range schemaKeys {
		envName := envNameFor(key)
		raw, ok := lookup(envName)
		if !ok {
			continue
		}
		val, err := parseEnvValue(key, specs[key].kind, envName, raw)
		if err != nil {
			return nil, err
		}
		merged[key] = val
	}

	// Flag layer (highest precedence).
	flagKeys := make([]string, 0, len(opts.Flags))
	for k := range opts.Flags {
		flagKeys = append(flagKeys, k)
	}
	sort.Strings(flagKeys)
	for _, key := range flagKeys {
		spec, ok := specs[key]
		if !ok {
			return nil, invalid("unknown flag override for configuration key %q", key)
		}
		val, err := parseFlagValue(key, spec.kind, opts.Flags[key])
		if err != nil {
			return nil, err
		}
		merged[key] = val
	}

	cfg := Default()
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := applyValue(cfg, key, merged[key]); err != nil {
			return nil, err
		}
	}
	if err := validateCrossField(cfg); err != nil {
		return nil, err
	}
	return finalize(cfg)
}

// FeatureView returns the runtime view that is the single source of truth for
// whether an experimental feature is enabled.
func (c *Config) FeatureView() *FeatureView {
	if c == nil {
		return newFeatureView(false, nil)
	}
	if c.view == nil {
		return newFeatureView(c.Experimental.Enabled, c.Experimental.Features)
	}
	return c.view
}

// ProxyTrust returns the trusted-proxy resolver built from trusted_proxies.
// With trusted_proxies unset, forwarding headers are never trusted. A nil or
// zero Config trusts nobody.
func (c *Config) ProxyTrust() *platform.ProxyTrust {
	if c == nil || c.proxyTrust == nil {
		return emptyProxyTrust()
	}
	return c.proxyTrust
}

func emptyProxyTrust() *platform.ProxyTrust {
	t, _ := platform.NewProxyTrust(nil)
	return t
}

// finalize builds the derived read-only views (FeatureView, ProxyTrust).
func finalize(c *Config) (*Config, error) {
	trust, err := platform.NewProxyTrust(c.TrustedProxies)
	if err != nil {
		// trusted_proxies is already validated per entry in applyValue; this is
		// defence in depth and deliberately does not echo the rejected value.
		return nil, invalid(`configuration key "trusted_proxies": invalid CIDR prefix`)
	}
	c.proxyTrust = trust
	c.view = newFeatureView(c.Experimental.Enabled, c.Experimental.Features)
	return c, nil
}

func invalid(format string, args ...any) error {
	return errors.NewInvalidConfig("config: " + fmt.Sprintf(format, args...))
}

func envNameFor(key string) string {
	return "SUZUMEMCP_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func loadConfigFile(path string, explicit bool) (map[string]any, error) {
	info, err := os.Stat(path)
	if err != nil {
		if stderrors.Is(err, fs.ErrNotExist) {
			if !explicit {
				return map[string]any{}, nil
			}
			return nil, invalid("configuration file %q does not exist", path)
		}
		return nil, invalid("configuration file %q cannot be read", path)
	}
	if info.IsDir() {
		return nil, invalid("configuration file %q is a directory", path)
	}
	if info.Size() > maxConfigFileBytes {
		return nil, invalid("configuration file %q is too large (max %d bytes)", path, maxConfigFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, invalid("configuration file %q cannot be read", path)
	}
	root, terr := parseTOML(data)
	if terr != nil {
		return nil, invalid("configuration file %q: parse error at line %d, column %d: %s", path, terr.line, terr.col, terr.reason)
	}
	return flattenTOML(root)
}

// flattenTOML maps a parsed TOML tree onto canonical configuration keys,
// rejecting unknown keys and wrong TOML types. The only table of arbitrary keys
// is [experimental.features] (feature name -> boolean).
func flattenTOML(root map[string]any) (map[string]any, error) {
	out := map[string]any{}
	var walk func(path []string, node map[string]any) error
	walk = func(path []string, node map[string]any) error {
		for _, name := range sortedStringKeys(node) {
			v := node[name]
			childPath := make([]string, 0, len(path)+1)
			childPath = append(childPath, path...)
			childPath = append(childPath, name)
			joined := strings.Join(childPath, ".")
			if table, ok := v.(map[string]any); ok {
				if !knownTables[joined] {
					return invalid("unknown configuration key %q", joined)
				}
				if joined == "experimental.features" {
					feats := make(map[string]bool, len(table))
					for _, fk := range sortedStringKeys(table) {
						if !validFeatureName(fk) {
							return invalid(`configuration key "experimental.features": invalid feature name (allowed: letters, digits, '.', '_', '-', ':')`)
						}
						if _, nested := table[fk].(map[string]any); nested {
							return invalid("unknown configuration key %q", joined+"."+fk)
						}
						b, ok := table[fk].(bool)
						if !ok {
							return invalid(`configuration key "experimental.features": a feature toggle must be a boolean`)
						}
						feats[fk] = b
					}
					out[joined] = feats
					continue
				}
				if err := walk(childPath, table); err != nil {
					return err
				}
				continue
			}
			spec, ok := specs[joined]
			if !ok {
				return invalid("unknown configuration key %q", joined)
			}
			typed, err := convertTOMLValue(joined, spec.kind, v)
			if err != nil {
				return err
			}
			out[joined] = typed
		}
		return nil
	}
	if err := walk(nil, root); err != nil {
		return nil, err
	}
	return out, nil
}

func convertTOMLValue(key string, kind valueKind, raw any) (any, error) {
	switch kind {
	case kindBool:
		b, ok := raw.(bool)
		if !ok {
			return nil, wrongType(key, "a boolean")
		}
		return b, nil
	case kindInt:
		n, ok := raw.(int64)
		if !ok {
			return nil, wrongType(key, "an integer")
		}
		return n, nil
	case kindString:
		s, ok := raw.(string)
		if !ok {
			return nil, wrongType(key, "a string")
		}
		return s, nil
	case kindStringList:
		arr, ok := raw.([]any)
		if !ok {
			return nil, wrongType(key, "an array of strings")
		}
		list := make([]string, 0, len(arr))
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, wrongType(key, "an array of strings")
			}
			list = append(list, s)
		}
		return list, nil
	case kindBoolMap:
		m, ok := raw.(map[string]bool)
		if !ok {
			return nil, wrongType(key, "a table of feature name = boolean")
		}
		return m, nil
	}
	return nil, invalid("configuration key %q has an unsupported type", key)
}

func wrongType(key, expected string) error {
	return invalid("configuration key %q has the wrong type (expected %s)", key, expected)
}

func parseEnvValue(key string, kind valueKind, envName, raw string) (any, error) {
	switch kind {
	case kindBool:
		switch raw {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, invalid(`environment variable %s must be "true" or "false"`, envName)
	case kindInt:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, invalid("environment variable %s must be a base-10 integer", envName)
		}
		return n, nil
	case kindString:
		return raw, nil
	case kindStringList:
		return splitCommaList(raw), nil
	case kindBoolMap:
		m, reason := parseFeatureList(raw)
		if reason != "" {
			return nil, invalid("environment variable %s: %s", envName, reason)
		}
		return m, nil
	}
	return nil, invalid("configuration key %q has an unsupported type", key)
}

func parseFlagValue(key string, kind valueKind, raw string) (any, error) {
	switch kind {
	case kindBool:
		switch raw {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, invalid(`flag for configuration key %q must be "true" or "false"`, key)
	case kindInt:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, invalid("flag for configuration key %q must be a base-10 integer", key)
		}
		return n, nil
	case kindString:
		return raw, nil
	case kindStringList:
		return splitCommaList(raw), nil
	case kindBoolMap:
		m, reason := parseFeatureList(raw)
		if reason != "" {
			return nil, invalid("flag for configuration key %q: %s", key, reason)
		}
		return m, nil
	}
	return nil, invalid("configuration key %q has an unsupported type", key)
}

func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// parseFeatureList parses "name", "name=true", "name=false" items separated by
// commas (environment SUZUMEMCP_EXPERIMENTAL_FEATURES and flag overrides).
func parseFeatureList(raw string) (map[string]bool, string) {
	out := map[string]bool{}
	if strings.TrimSpace(raw) == "" {
		return out, ""
	}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name := item
		val := true
		if i := strings.IndexByte(item, '='); i >= 0 {
			name = strings.TrimSpace(item[:i])
			switch strings.TrimSpace(item[i+1:]) {
			case "true":
				val = true
			case "false":
				val = false
			default:
				return nil, `feature toggle value must be "true" or "false"`
			}
		}
		if !validFeatureName(name) {
			return nil, "invalid feature name"
		}
		out[name] = val
	}
	return out, ""
}

func validFeatureName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':'
		if !ok {
			return false
		}
	}
	return true
}

func applyValue(cfg *Config, key string, val any) error {
	switch key {
	case "server.listen":
		norm, reason := normalizeListenAddress(val.(string))
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		cfg.Server.Listen = norm
	case "server.tls_cert":
		norm, reason := normalizeOptionalAbsPath(val.(string))
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		cfg.Server.TLSCert = norm
	case "server.tls_key":
		norm, reason := normalizeOptionalAbsPath(val.(string))
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		cfg.Server.TLSKey = norm

	case "experimental.enabled":
		cfg.Experimental.Enabled = val.(bool)
	case "experimental.features":
		src := val.(map[string]bool)
		feats := make(map[string]bool, len(src))
		for k, v := range src {
			feats[k] = v
		}
		cfg.Experimental.Features = feats

	case "oauth.dcr_mode":
		s := val.(string)
		switch s {
		case DCRDisabled, DCRApprovalRequired, DCROpen, DCRInitialAccessToken:
			cfg.OAuth.DCRMode = s
		default:
			return invalid(`configuration key %q: not one of the allowed values (allowed: disabled, approval_required, open, initial_access_token)`, key)
		}
	case "oauth.dcr_pending_ttl_sec":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.OAuth.DCRPendingTTLSec = n
	case "oauth.cimd_enabled":
		cfg.OAuth.CIMDEnabled = val.(bool)
	case "oauth.access_token_ttl_sec":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.OAuth.AccessTokenTTLSec = n
	case "oauth.auth_code_ttl_sec":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.OAuth.AuthCodeTTLSec = n
	case "oauth.code_ttl_sec":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.OAuth.CodeTTLSec = n

	case "console.access_token_ttl_sec":
		n, err := rangeInt(key, val, MinConsoleAccessTokenTTLSec, MaxConsoleAccessTokenTTLSec)
		if err != nil {
			return err
		}
		cfg.Console.AccessTokenTTLSec = n
	case "console.session_idle_ttl_sec":
		n, err := rangeInt(key, val, MinConsoleSessionIdleTTLSec, MaxConsoleSessionIdleTTLSec)
		if err != nil {
			return err
		}
		cfg.Console.SessionIdleTTLSec = n
	case "console.session_max_ttl_sec":
		n, err := rangeInt(key, val, MinConsoleSessionMaxTTLSec, MaxConsoleSessionMaxTTLSec)
		if err != nil {
			return err
		}
		cfg.Console.SessionMaxTTLSec = n
	case "console.reauth_ttl_sec":
		n, err := rangeInt(key, val, MinConsoleReauthTTLSec, MaxConsoleReauthTTLSec)
		if err != nil {
			return err
		}
		cfg.Console.ReauthTTLSec = n
	case "console.mfa":
		s := val.(string)
		switch s {
		case MFAWebAuthn, MFATOTP:
			cfg.Console.MFA = s
		default:
			return invalid(`configuration key %q: not one of the allowed values (allowed: webauthn, totp)`, key)
		}
	case "console.allowed_origins":
		src := val.([]string)
		origins := make([]string, 0, len(src))
		for i, raw := range src {
			norm, reason := normalizeOrigin(raw)
			if reason != "" {
				return invalid("configuration key %q entry %d: %s", key, i+1, reason)
			}
			origins = append(origins, norm)
		}
		cfg.Console.AllowedOrigins = origins
	case "console.refresh_rotation":
		cfg.Console.RefreshRotation = val.(bool)
	case "console.socket_path":
		raw := val.(string)
		for _, part := range strings.Split(filepath.ToSlash(raw), "/") {
			if part == "." || part == ".." {
				return invalid("configuration key %q: path traversal segments are not allowed", key)
			}
		}
		norm, reason := validateAbsPath(raw)
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		if len(norm) > MaxSocketPathBytes {
			return invalid("configuration key %q must be at most %d bytes", key, MaxSocketPathBytes)
		}
		if strings.ContainsAny(norm, " \t") {
			return invalid("configuration key %q: must not contain whitespace", key)
		}
		cfg.Console.SocketPath = norm

	case "mcp.static_bearer_enabled":
		cfg.MCP.StaticBearerEnabled = val.(bool)
	case "mcp.ai_tools_enabled":
		cfg.MCP.AIToolsEnabled = val.(bool)
	case "mcp.tool_timeout_sec":
		n, err := rangeInt(key, val, MinMCPToolTimeoutSec, MaxMCPToolTimeoutSec)
		if err != nil {
			return err
		}
		cfg.MCP.ToolTimeoutSec = n

	case "api.events_long_poll_sec":
		n, err := rangeInt(key, val, 1, MaxEventsLongPollSec)
		if err != nil {
			return err
		}
		cfg.API.EventsLongPollSec = n
	case "api.uploads_enabled":
		cfg.API.UploadsEnabled = val.(bool)

	case "files.share_enabled":
		cfg.Files.ShareEnabled = val.(bool)
	case "files.webdav_enabled":
		cfg.Files.WebDAVEnabled = val.(bool)

	case "limits.storage_max_bytes":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.Limits.StorageMaxBytes = n
	case "limits.content_max_bytes":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.Limits.ContentMaxBytes = n
	case "limits.chunk_max_bytes":
		n, err := rangeInt(key, val, 1, math.MaxInt64)
		if err != nil {
			return err
		}
		cfg.Limits.ChunkMaxBytes = n
	case "pre_signature_body_max_bytes":
		n, err := rangeInt(key, val, 1, MaxPreSignatureBodyMaxBytes)
		if err != nil {
			return err
		}
		cfg.PreSignatureBodyMaxBytes = n

	case "public_url":
		norm, reason := normalizePublicURL(val.(string))
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		cfg.PublicURL = norm
	case "trusted_proxies":
		src := val.([]string)
		proxies := make([]string, 0, len(src))
		for i, raw := range src {
			s := strings.TrimSpace(raw)
			if s == "" {
				return invalid(`configuration key %q entry %d: must not be empty`, key, i+1)
			}
			if _, err := platform.NewProxyTrust([]string{s}); err != nil {
				return invalid(`configuration key %q entry %d: not a valid CIDR prefix`, key, i+1)
			}
			proxies = append(proxies, s)
		}
		cfg.TrustedProxies = proxies
	case "data_dir":
		norm, reason := validateAbsPath(val.(string))
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		cfg.DataDir = norm
	case "master_key_path":
		norm, reason := validateAbsPath(val.(string))
		if reason != "" {
			return invalid("configuration key %q: %s", key, reason)
		}
		cfg.MasterKeyPath = norm

	default:
		return invalid("unknown configuration key %q", key)
	}
	return nil
}

func rangeInt(key string, val any, min, max int64) (int64, error) {
	v := val.(int64)
	if v < min {
		return 0, invalid("configuration key %q must be at least %d", key, min)
	}
	if max != math.MaxInt64 && v > max {
		return 0, invalid("configuration key %q is out of range (allowed %d..%d)", key, min, max)
	}
	return v, nil
}

func validateCrossField(c *Config) error {
	if (c.Server.TLSCert == "") != (c.Server.TLSKey == "") {
		return invalid(`configuration keys "server.tls_cert" and "server.tls_key" must be set together`)
	}
	if c.Limits.ChunkMaxBytes > c.Limits.ContentMaxBytes {
		return invalid(`configuration key "limits.chunk_max_bytes" must not exceed "limits.content_max_bytes"`)
	}
	if c.Limits.ContentMaxBytes > c.Limits.StorageMaxBytes {
		return invalid(`configuration key "limits.content_max_bytes" must not exceed "limits.storage_max_bytes"`)
	}
	if c.Console.SessionIdleTTLSec > c.Console.SessionMaxTTLSec {
		return invalid(`configuration key "console.session_idle_ttl_sec" must not exceed "console.session_max_ttl_sec"`)
	}
	return nil
}

// normalizePublicURL validates and normalizes public_url:
//   - https only, no userinfo, no query, no fragment
//   - host is lower-cased; a default :443 port is dropped
//   - trailing slashes are removed, so "https://host/" becomes "https://host"
//   - an optional base path is preserved without its trailing slash
//
// The returned reason never contains the input value.
func normalizePublicURL(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "is not a valid URL"
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" {
		return "", "is not a valid URL"
	}
	if strings.ToLower(u.Scheme) != "https" {
		return "", "must use the https scheme"
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "must not contain userinfo, a query or a fragment"
	}
	host, ok := normalizeHostPort(u, "https")
	if !ok {
		return "", "has an invalid host or port"
	}
	path := u.EscapedPath()
	for len(path) > 0 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		return "", "has an invalid path"
	}
	if strings.ContainsAny(path, " \t\r\n") {
		return "", "has an invalid path"
	}
	return "https://" + host + path, ""
}

// normalizeOrigin validates an allowed_origins entry as a scheme://host[:port]
// origin (http or https, no path, query, fragment, userinfo or wildcard) and
// returns its normalized lowercase form.
func normalizeOrigin(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "must not be empty"
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "is not a valid origin"
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" {
		return "", "is not a valid origin"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "must use http or https"
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "must not contain userinfo, a query or a fragment"
	}
	if u.Path != "" && u.Path != "/" {
		return "", "must not contain a path"
	}
	if strings.Contains(u.Hostname(), "*") {
		return "", "must not contain a wildcard"
	}
	host, ok := normalizeHostPort(u, scheme)
	if !ok {
		return "", "has an invalid host or port"
	}
	return scheme + "://" + host, ""
}

// normalizeHostPort lower-cases the host and drops the default port for scheme.
func normalizeHostPort(u *url.URL, scheme string) (string, bool) {
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || strings.ContainsAny(hostname, " \t\r\n/@\\?#*") {
		return "", false
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			return host, true
		}
		host += ":" + port
	}
	return host, true
}

// normalizeListenAddress validates a host:port TCP listen address and returns
// its canonical form (net.JoinHostPort). An empty host (":8080", all
// interfaces) and the ephemeral port 0 (tests, 127.0.0.1:0) are accepted; a
// missing port or a port outside 0..65535 is rejected. The reason never
// contains the input value.
func normalizeListenAddress(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "must be a non-empty host:port address"
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", "must not contain whitespace or control characters"
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", "must be a host:port address"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "", "has an invalid port"
	}
	if strings.ContainsAny(host, "/\\?#@ ") {
		return "", "has an invalid host"
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), ""
}

// normalizeOptionalAbsPath validates an optional absolute file path: an empty
// value (unset) is allowed unchanged; otherwise validateAbsPath applies.
func normalizeOptionalAbsPath(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	return validateAbsPath(s)
}

func validateAbsPath(raw string) (string, string) {
	if raw == "" {
		return "", "must be a non-empty absolute path"
	}
	if strings.ContainsRune(raw, 0) {
		return "", "must not contain a NUL byte"
	}
	if strings.ContainsAny(raw, "\r\n") {
		return "", "must not contain control characters"
	}
	if !filepath.IsAbs(raw) {
		return "", "must be an absolute path"
	}
	cleaned := filepath.Clean(raw)
	if !filepath.IsAbs(cleaned) {
		return "", "must be an absolute path"
	}
	return cleaned, ""
}
