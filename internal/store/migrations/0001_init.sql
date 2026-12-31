-- 0001_init.sql — initial SuzumeMCP/server schema (PR-03).
--
-- DDL mirrors docs/suzumemcp-server-implementation-plan.md §2.2 (schema_migrations,
-- server_state), §2.3.1 (server_keys, revoked_key_ids, server_secrets),
-- §2.2/§2.3.3 (audit_logs with append-only triggers), §2.3.5 (config_docs) and
-- §2.3.3 (principals skeleton).
--
-- Note: schema_migrations is also created by the migration runner before the
-- first migration runs; IF NOT EXISTS keeps this file self-contained.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  checksum   TEXT NOT NULL,      -- sha256 hex of the migration SQL file contents
  applied_at INTEGER NOT NULL
);

CREATE TABLE server_state (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE server_keys (
  key_id          TEXT PRIMARY KEY,          -- 'sha256:' + hex(sha256(SPKI DER))
  purpose         TEXT NOT NULL CHECK (purpose IN
                    ('snp_pinned_contract','snp_server_ed25519','e2ee_p256','server_release_pin')),
  alg             TEXT NOT NULL CHECK (alg IN ('Ed25519','ECDSA_P256')),
  public_key      BLOB NOT NULL,             -- SPKI DER
  private_key_enc BLOB,                      -- AES-256-GCM(KEK, PKCS#8, AAD=purpose|key_id|kek_ver); pin only: NULL
  kek_version     INTEGER NOT NULL DEFAULT 1,
  status          TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at      INTEGER NOT NULL,
  not_after       INTEGER,
  rotated_at      INTEGER,
  revoked_at      INTEGER,
  revoked_reason  TEXT
);
CREATE UNIQUE INDEX ux_server_keys_active ON server_keys(purpose) WHERE status = 'active';

CREATE TABLE revoked_key_ids (
  key_id        TEXT PRIMARY KEY,
  purpose       TEXT NOT NULL,
  revoked_at    INTEGER NOT NULL,
  reason        TEXT,
  source        TEXT NOT NULL CHECK (source IN ('bundle','manual','cli')),
  bundle_sha256 TEXT,
  spec_version  TEXT
);

CREATE TABLE server_secrets (
  name        TEXT PRIMARY KEY CHECK (name IN
                ('oauth_code_hmac','oauth_wait_hmac','ip_hash_salt','dpop_nonce_hmac')),
  value_enc   BLOB NOT NULL,                 -- AES-256-GCM(KEK, AAD='server_secrets'|name)
  kek_version INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  rotated_at  INTEGER
);

CREATE TABLE audit_logs (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  ts           INTEGER NOT NULL,
  actor_type   TEXT NOT NULL CHECK (actor_type IN ('owner','ai','node','client','system','cli')),
  actor_id     TEXT,
  action       TEXT NOT NULL,
  target_type  TEXT,
  target_id    TEXT,
  outcome      TEXT NOT NULL CHECK (outcome IN ('success','failure','denied')),
  request_id   TEXT,
  ip_hash      TEXT,
  detail_json  TEXT                                     -- redacted. no token, code plaintext or secret
);
CREATE INDEX ix_audit_ts ON audit_logs(ts);
CREATE INDEX ix_audit_actor ON audit_logs(actor_id, ts);
CREATE INDEX ix_audit_action ON audit_logs(action, ts);
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;

CREATE TABLE config_docs (
  name       TEXT PRIMARY KEY CHECK (name IN ('guardrails','settings','features','mcp_aliases')),
  version    INTEGER NOT NULL DEFAULT 1,
  etag       TEXT NOT NULL,
  body_json  TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT
);

CREATE TABLE principals (
  id                TEXT PRIMARY KEY,                  -- 'owner_'/'ai_' + ULID ('node_' + ULID mirrors nodes)
  kind              TEXT NOT NULL CHECK (kind IN ('owner','ai','node')),
  name              TEXT NOT NULL,
  display_name      TEXT,
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  is_console_admin  INTEGER NOT NULL DEFAULT 0 CHECK (is_console_admin = 0 OR kind = 'owner'),
  wake_policy       TEXT NOT NULL DEFAULT 'none' CHECK (wake_policy IN ('none','poll','webhook','node')),
  notify_json       TEXT,
  wake_config_json  TEXT,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  disabled_at       INTEGER
);
CREATE UNIQUE INDEX ux_principals_name ON principals(name) WHERE kind != 'node';
