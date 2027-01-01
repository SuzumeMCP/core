-- 0002_oauth.sql — OAuth 2.0 core schema (PR-06).
--
-- DDL mirrors docs/suzumemcp-server-implementation-plan.md §2.3.2 exactly:
-- oauth_clients, oauth_authorize_requests, oauth_auth_codes, token_families,
-- tokens, nonces, dpop_nonces, auth_failures and cimd_cache.

CREATE TABLE oauth_clients (
  client_id                   TEXT PRIMARY KEY,        -- 'cli_' + ULID. CIMD は client_id URL
  client_secret_hash          TEXT,                    -- SHA-256(secret). public client は NULL
  client_name                 TEXT NOT NULL,
  client_uri                  TEXT,
  redirect_uris               TEXT NOT NULL,           -- JSON array（完全一致照合）
  redirect_hosts              TEXT NOT NULL,           -- JSON array（scheme://host[:port]）
  grant_types                 TEXT NOT NULL,           -- JSON array
  response_types              TEXT NOT NULL,           -- JSON array
  scope                       TEXT NOT NULL DEFAULT '',
  token_endpoint_auth_method  TEXT NOT NULL CHECK (token_endpoint_auth_method IN
                                ('client_secret_basic','client_secret_post','none')),
  registration_method         TEXT NOT NULL CHECK (registration_method IN ('pre_registered','dcr','cimd')),
  registration_status         TEXT NOT NULL CHECK (registration_status IN ('approved','pending_approval','denied')),
  is_trusted_console          INTEGER NOT NULL DEFAULT 0,
  metadata_json               TEXT,                    -- DCR/CIMD 登録原文（表示・監査）
  created_at                  INTEGER NOT NULL,
  expires_at                  INTEGER,                 -- pending は 24h で自動削除
  approved_at                 INTEGER,
  approved_by                 TEXT,
  denied_at                   INTEGER,
  last_used_at                INTEGER,
  CHECK (is_trusted_console = 0 OR registration_method = 'pre_registered')
);
CREATE INDEX ix_oauth_clients_status ON oauth_clients(registration_status, expires_at);

CREATE TABLE oauth_authorize_requests (
  request_id                 TEXT PRIMARY KEY,         -- 'oar_' + ULID
  code_hmac                  TEXT NOT NULL UNIQUE,     -- HMAC-SHA-256(oauth_code_hmac, 8 桁コード) hex
  client_id                  TEXT NOT NULL REFERENCES oauth_clients(client_id),
  redirect_uri               TEXT NOT NULL,
  redirect_host              TEXT NOT NULL,            -- scheme://host[:port]（lookup 用に固定保存）
  resource                   TEXT NOT NULL,            -- aud: mcp|api|board|console
  scope                      TEXT NOT NULL,
  state                      TEXT,
  code_challenge             TEXT NOT NULL,            -- PKCE S256 のみ
  code_challenge_method      TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
  status                     TEXT NOT NULL CHECK (status IN
                               ('issued','looked_up','approved','denied','expired','invalidated','consumed')),
  failure_count              INTEGER NOT NULL DEFAULT 0, -- 同一コード失敗（10 で invalidated）
  phishing_level             TEXT CHECK (phishing_level IN ('none','caution','danger')),
  acknowledged_redirect_host INTEGER NOT NULL DEFAULT 0,
  wait_cookie_hash           TEXT NOT NULL,            -- suzume_oauth_wait 値の SHA-256
  created_at                 INTEGER NOT NULL,
  expires_at                 INTEGER NOT NULL,         -- +600 秒
  looked_up_at               INTEGER,
  decided_at                 INTEGER,
  decided_by                 TEXT,                     -- admin_principal_id
  decision_reason            TEXT,
  delivered_at               INTEGER,                  -- 結果配信は 1 回限り（配信後 Cookie 失効）
  auth_code_hash             TEXT
);
CREATE INDEX ix_oar_expires ON oauth_authorize_requests(expires_at);
CREATE INDEX ix_oar_wait ON oauth_authorize_requests(wait_cookie_hash);
CREATE INDEX ix_oar_status ON oauth_authorize_requests(status, expires_at);

CREATE TABLE oauth_auth_codes (
  code_hash        TEXT PRIMARY KEY,                   -- SHA-256(認可コード) hex
  request_id       TEXT NOT NULL REFERENCES oauth_authorize_requests(request_id),
  client_id        TEXT NOT NULL,
  principal_id     TEXT NOT NULL,                      -- 決裁した admin_principal_id
  resource         TEXT NOT NULL,                      -- aud
  scope            TEXT NOT NULL,
  redirect_uri     TEXT NOT NULL,
  code_challenge   TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,                   -- 短命（既定 60 秒）
  consumed_at      INTEGER
);

CREATE TABLE token_families (
  family_id          TEXT PRIMARY KEY,                 -- 'tf_' + ULID
  principal_id       TEXT NOT NULL,
  client_id          TEXT,
  audience           TEXT NOT NULL CHECK (audience IN ('mcp','api','board','console')),
  created_at         INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,                -- 絶対上限（スライディング延長なし）
  revoked_at         INTEGER,
  revoked_reason     TEXT
);

CREATE TABLE tokens (
  id             TEXT PRIMARY KEY,                     -- 'tok_' + ULID
  token_hash     TEXT NOT NULL UNIQUE,                 -- SHA-256(Opaque 256bit 値) hex
  token_type     TEXT NOT NULL CHECK (token_type IN ('access','refresh','static_bearer')),
  family_id      TEXT REFERENCES token_families(family_id),
  parent_token_id TEXT REFERENCES tokens(id),
  client_id      TEXT,
  principal_id   TEXT NOT NULL REFERENCES principals(id),
  audience       TEXT NOT NULL CHECK (audience IN ('mcp','api','board','console')),
  scope          TEXT NOT NULL DEFAULT '',
  cnf_jkt        TEXT,                                 -- DPoP/端末鍵 JWK thumbprint（sender-constrained）
  issued_at      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  used_at        INTEGER,                              -- RT 再利用検知（1 回でも使えば non-NULL）
  revoked_at     INTEGER,
  revoked_reason TEXT
);
CREATE INDEX ix_tokens_family ON tokens(family_id);
CREATE INDEX ix_tokens_principal ON tokens(principal_id, audience);
CREATE INDEX ix_tokens_expires ON tokens(expires_at);

CREATE TABLE nonces (
  kind       TEXT NOT NULL CHECK (kind IN ('dpop_jti','http_sig_nonce','snp_nonce','snp_pair_nonce')),
  key_id     TEXT NOT NULL,
  nonce_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,                         -- SNP は最低 180 秒窓
  PRIMARY KEY (kind, key_id, nonce_hash)
) WITHOUT ROWID;
CREATE INDEX ix_nonces_expires ON nonces(expires_at);

CREATE TABLE dpop_nonces (
  nonce_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
);

CREATE TABLE auth_failures (
  bucket            TEXT NOT NULL,                     -- 例 'code_lookup|<admin_principal_id>|<ip_hash>'
  kind              TEXT NOT NULL CHECK (kind IN
                      ('console_login','console_mfa','console_reauth','code_lookup','dcr_admin','dav_basic')),
  failure_count     INTEGER NOT NULL DEFAULT 0,
  window_started_at INTEGER NOT NULL,
  locked_until      INTEGER,                           -- <= now なら自動解除
  backoff_step      INTEGER NOT NULL DEFAULT 0,        -- 60s→倍増→上限 900s
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (bucket, kind)
);

CREATE TABLE cimd_cache (
  client_id_url TEXT PRIMARY KEY,
  metadata_json TEXT NOT NULL,
  etag          TEXT,
  fetched_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL
);
