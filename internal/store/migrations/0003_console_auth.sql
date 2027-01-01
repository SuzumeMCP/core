-- 0003_console_auth.sql — Console authentication schema (PR-07).
--
-- DDL mirrors docs/suzumemcp-server-implementation-plan.md §2.3.3 exactly:
-- webauthn_credentials, totp_credentials, device_keys, console_sessions,
-- console_challenges and reauth_tokens (plus ix_reauth_lookup).
--
-- The principals table created by 0001_init.sql already carries every column
-- of the §2.3.3 principals definition (id, kind, name, display_name, status,
-- is_console_admin, wake_policy, notify_json, wake_config_json, created_at,
-- updated_at, disabled_at, ux_principals_name), so no ALTER is needed here.
-- principal_grants is intentionally NOT created: it belongs to PR-11
-- (0005_console_governance.sql).

CREATE TABLE webauthn_credentials (
  id                 TEXT PRIMARY KEY,
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  credential_id      BLOB NOT NULL UNIQUE,
  public_key         BLOB NOT NULL,
  sign_count         INTEGER NOT NULL DEFAULT 0,
  aaguid             TEXT,
  transports         TEXT,                              -- JSON array
  name               TEXT,
  backup_eligible    INTEGER NOT NULL DEFAULT 0,
  backup_state       INTEGER NOT NULL DEFAULT 0,
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER
);

CREATE TABLE totp_credentials (
  id                 TEXT PRIMARY KEY,
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  secret_enc         BLOB NOT NULL,                     -- AES-256-GCM(KEK)
  algorithm          TEXT NOT NULL DEFAULT 'SHA1' CHECK (algorithm = 'SHA1'),
  digits             INTEGER NOT NULL DEFAULT 6 CHECK (digits = 6),
  period             INTEGER NOT NULL DEFAULT 30 CHECK (period = 30),
  used_totp_step     INTEGER,                           -- 使用済み最大ステップ（±1 以内・リプレイ拒否）
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER
);

CREATE TABLE device_keys (
  id                 TEXT PRIMARY KEY,
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  key_id             TEXT NOT NULL UNIQUE,              -- 'sha256:' + hex(SPKI)
  jkt                TEXT NOT NULL UNIQUE,              -- RFC 7638 thumbprint（cnf_jkt と照合）
  alg                TEXT NOT NULL CHECK (alg IN ('ecdsa-p256-sha256','ES256')),
  public_key         BLOB NOT NULL,                     -- SPKI (P-256)
  label              TEXT,
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','revoked')),
  created_at         INTEGER NOT NULL,
  last_used_at       INTEGER,
  revoked_at         INTEGER
);

CREATE TABLE console_sessions (
  id                 TEXT PRIMARY KEY,                  -- 'cs_' + ULID
  session_hash       TEXT NOT NULL UNIQUE,              -- SHA-256(__Host-suzume_session 値) hex
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  auth_method        TEXT NOT NULL CHECK (auth_method IN
                       ('cookie_webauthn','cookie_totp','device_key_dpop','device_key_rfc9421')),
  csrf_token_hash    TEXT,                              -- Cookie セッションのみ
  ua_hash            TEXT NOT NULL,
  initial_ip_hash    TEXT NOT NULL,
  created_at         INTEGER NOT NULL,
  last_seen_at       INTEGER NOT NULL,
  idle_expires_at    INTEGER NOT NULL,                  -- 既定 43200
  max_expires_at     INTEGER NOT NULL,                  -- 既定 86400（上限 604800）
  revoked_at         INTEGER,
  revoke_reason      TEXT
);

CREATE TABLE console_challenges (
  id                 TEXT PRIMARY KEY,                  -- 'chl_' + ULID
  challenge_hash     TEXT NOT NULL UNIQUE,
  admin_principal_id TEXT,
  purpose            TEXT NOT NULL CHECK (purpose IN ('webauthn_login','webauthn_register','totp_enroll')),
  payload_json       TEXT,
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,
  consumed_at        INTEGER
);

CREATE TABLE reauth_tokens (
  id                 TEXT PRIMARY KEY,
  token_hash         TEXT NOT NULL UNIQUE,              -- SHA-256(reauth_token) hex
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  session_id         TEXT NOT NULL REFERENCES console_sessions(id),
  action_scope       TEXT NOT NULL,                     -- oauth.decide / keys.manage / stops.release / ... / grants.write
  mode               TEXT NOT NULL CHECK (mode IN ('single_use','scope_reusable')),
  target_id          TEXT,                              -- single_use は NOT NULL
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,                  -- 既定 300 秒
  consumed_at        INTEGER,
  CHECK (mode != 'single_use' OR target_id IS NOT NULL)
);
CREATE INDEX ix_reauth_lookup ON reauth_tokens(admin_principal_id, action_scope, expires_at);
