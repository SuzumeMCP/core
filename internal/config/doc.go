// Package config is the L0 configuration loader: config.toml parsing with
// unknown-key rejection (CO_CFG101), flag > environment > file > default
// precedence, value validation, the experimental.enabled two-stage feature
// gate, and the runtime FeatureView that is the single source of truth for
// whether a feature is enabled.
//
// Configuration keys (canonical dotted names; unknown keys fail with CO_CFG101):
//
//	server.listen                    string  127.0.0.1:8080 (host:port; loopback plaintext behind a reverse proxy)
//	server.tls_cert                  string  "" (PEM certificate path; direct TLS only when both tls_cert and tls_key are set)
//	server.tls_key                   string  "" (PEM private key path; one of the pair alone is CO_CFG101)
//	experimental.enabled             bool    default false
//	experimental.features            table   feature name -> bool (stored; effective only when experimental.enabled is true)
//	oauth.dcr_mode                   enum    disabled (default) | approval_required | open | initial_access_token
//	oauth.dcr_pending_ttl_sec        int     86400
//	oauth.cimd_enabled               bool    true
//	oauth.access_token_ttl_sec       int     3600
//	oauth.auth_code_ttl_sec          int     60
//	oauth.code_ttl_sec               int     600
//	console.access_token_ttl_sec     int     600  (300..900)
//	console.session_idle_ttl_sec     int     43200 (300..86400, <= session_max_ttl_sec)
//	console.session_max_ttl_sec      int     86400 (300..604800)
//	console.reauth_ttl_sec           int     300  (60..300)
//	console.mfa                      enum    webauthn (default) | totp
//	console.allowed_origins          array   default []
//	console.refresh_rotation         bool    true
//	mcp.static_bearer_enabled        bool    true
//	mcp.ai_tools_enabled             bool    false
//	mcp.tool_timeout_sec             int     90   (1..300; MCP tools/call deadline, MC_TOL901)
//	api.events_long_poll_sec         int     30 (1..60)
//	api.uploads_enabled              bool    true
//	files.share_enabled              bool    true
//	files.webdav_enabled             bool    true
//	limits.storage_max_bytes         int     10737418240
//	limits.content_max_bytes         int     1073741824
//	limits.chunk_max_bytes           int     8388608
//	pre_signature_body_max_bytes     int     65536 (1..1048576)
//	public_url                       string  "" (normalized https://host without trailing slash)
//	trusted_proxies                  array   default [] (CIDR prefixes; empty trusts X-Forwarded-For to nobody)
//	data_dir                         string  /var/lib/suzumemcp
//	master_key_path                  string  /etc/suzumemcp/master.key
//
// Environment variables are SUZUMEMCP_ + the key uppercased with '.' -> '_'
// (for example SUZUMEMCP_OAUTH_DCR_MODE, SUZUMEMCP_PUBLIC_URL,
// SUZUMEMCP_EXPERIMENTAL_ENABLED). Lists are comma-separated;
// SUZUMEMCP_EXPERIMENTAL_FEATURES takes comma-separated "name" or
// "name=true|false" items. SUZUMEMCP_CONFIG names the config file, which
// --config overrides. Lookup of an implicit default file that does not exist
// is not an error; an explicit missing file is CO_CFG101.
//
// Dependencies: platform, errors (L0).
package config
