-- 0005_snp_nodes.sql — PR-10 SNP v0.2.0 Node domain (plan §2.3.4, 13 tables)
-- plus the Server's own SNP signing key table (snp_server_keys).
--
-- The 13 §2.3.4 tables are created exactly as specified. node_pairings
-- additionally keeps the pairing request's descriptive fields (name,
-- platform, software, host, tags) so that approval can create the nodes row
-- without asking the Node again. The previous migrations (0001-0004) are not
-- modified.

CREATE TABLE node_pairings (
  pairing_id        TEXT PRIMARY KEY,                   -- 'pair_' + ULID
  node_commit       TEXT NOT NULL,                      -- sha256(JCS(node_key, node_nonce)) hex
  node_key          TEXT,                               -- reveal 後（SPKI base64url）
  node_nonce        TEXT NOT NULL,
  server_nonce      TEXT NOT NULL,
  server_key_id     TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN
                      ('committed','revealed','approved','denied','expired','discarded')),
  mismatches        INTEGER NOT NULL DEFAULT 0,         -- 確認コード不一致。3 回で discarded
  ip_hash           TEXT,
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,                   -- 600 秒
  revealed_at       INTEGER,
  decided_at        INTEGER,
  decided_by        TEXT,
  node_id           TEXT,
  name              TEXT,                               -- POST /pair の name（承認時に nodes.name へ）
  platform          TEXT,                               -- POST /pair の platform
  software          TEXT,                               -- POST /pair の software
  host              TEXT,                               -- POST /pair の host
  tags_json         TEXT                                -- POST /pair の tags（JSON array）
);
CREATE INDEX ix_pairings_status ON node_pairings(status, expires_at);

CREATE TABLE node_groups (
  id         TEXT PRIMARY KEY,                          -- 'ng_' + ULID
  name       TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE nodes (
  node_id                    TEXT PRIMARY KEY REFERENCES principals(id),
  name                       TEXT NOT NULL,
  platform                   TEXT,
  software_json              TEXT,
  protocol_major             INTEGER NOT NULL DEFAULT 0,
  protocol_minor             INTEGER NOT NULL DEFAULT 2,
  spec_patch                 INTEGER NOT NULL DEFAULT 0,
  verified_protocol_major    INTEGER NOT NULL,          -- ダウングレード拒否用に永続化
  verified_protocol_minor    INTEGER NOT NULL,
  verified_protocol_patch    INTEGER NOT NULL,
  manifest_hash              TEXT,
  group_id                   TEXT REFERENCES node_groups(id),
  status                     TEXT NOT NULL CHECK (status IN ('active','revoked')),
  connection_state           TEXT NOT NULL DEFAULT 'offline' CHECK (connection_state IN ('online','offline')),
  last_heartbeat_at          INTEGER,
  security_reload_required   INTEGER NOT NULL DEFAULT 0,
  protocol_reload_required   INTEGER NOT NULL DEFAULT 0,
  features_json              TEXT,
  limits_json                TEXT,
  paired_at                  INTEGER NOT NULL,
  approved_by                TEXT,
  revoked_at                 INTEGER,
  revoke_reason              TEXT
);

CREATE TABLE node_keys (
  node_id    TEXT NOT NULL REFERENCES nodes(node_id),
  key_id     TEXT NOT NULL,                             -- RFC 7638 thumbprint（HTTP-signature keyid）
  public_key BLOB NOT NULL,                             -- ECDSA P-256 SPKI
  alg        TEXT NOT NULL DEFAULT 'ecdsa-p256-sha256',
  status     TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at INTEGER NOT NULL,
  rotated_at INTEGER,
  revoked_at INTEGER,
  PRIMARY KEY (node_id, key_id)
);
CREATE UNIQUE INDEX ux_node_keys_active ON node_keys(node_id) WHERE status = 'active';

CREATE TABLE node_e2ee (
  node_id               TEXT PRIMARY KEY REFERENCES nodes(node_id),
  public_key            BLOB,                           -- HPKE P-256 非圧縮点 65B
  kid                   TEXT,                           -- RFC 7638 thumbprint of the e2ee_key
  suite                 TEXT NOT NULL DEFAULT 'hpke-base-p256-hkdf-sha256-aes-256-gcm',
  policy                TEXT NOT NULL CHECK (policy IN ('off','prefer','require')),
  supported             INTEGER NOT NULL DEFAULT 0,     -- Node の supported 宣言（negotiation 用）
  previous_kid          TEXT,
  previous_key          BLOB,                           -- 旧 e2ee_key 非圧縮点（300 秒猶予の復号用）
  previous_key_expires_at INTEGER,                      -- 300 秒猶予
  updated_at            INTEGER NOT NULL
);

CREATE TABLE node_mounts (
  node_id           TEXT NOT NULL REFERENCES nodes(node_id),
  mount             TEXT NOT NULL,                      -- '/c' '/photos' ...
  path_style        TEXT NOT NULL CHECK (path_style IN ('windows','posix','virtual_root')),
  case_sensitive    INTEGER NOT NULL,
  access            TEXT NOT NULL CHECK (access IN ('ro','rw')),
  allowed_mime      TEXT,                               -- JSON array
  backend           TEXT,
  max_file_bytes    INTEGER,
  supports_if_match INTEGER NOT NULL DEFAULT 1,         -- 公式 Node のローカル FS は true 必須
  supports_symlinks INTEGER NOT NULL DEFAULT 0,
  declared_at       INTEGER NOT NULL,
  PRIMARY KEY (node_id, mount)
);

CREATE TABLE node_manifests (
  node_id       TEXT PRIMARY KEY REFERENCES nodes(node_id),
  manifest_hash TEXT NOT NULL,
  raw_json      TEXT NOT NULL,
  docs_json     TEXT,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE node_operations (
  node_id           TEXT NOT NULL REFERENCES nodes(node_id),
  op_name           TEXT NOT NULL,
  operation_hash    TEXT NOT NULL,                      -- 現行宣言の JCS ハッシュ
  approved_hash     TEXT,                               -- 承認したハッシュ（実行時一致必須）
  risk              TEXT,
  exclusive_group   TEXT,
  idempotent        INTEGER,
  cancellable       INTEGER,
  input_schema_json TEXT,
  output_schema_json TEXT,
  approval_status   TEXT NOT NULL CHECK (approval_status IN ('approved','pending','rejected')),
  approval_reason   TEXT,
  approved_at       INTEGER,
  approved_by       TEXT,
  rejected_at       INTEGER,
  first_seen_at     INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (node_id, op_name)
);

CREATE TABLE node_docs (
  node_id         TEXT NOT NULL REFERENCES nodes(node_id),
  doc_id          TEXT NOT NULL,
  hash            TEXT NOT NULL,
  title           TEXT,
  body            TEXT NOT NULL,
  approval_status TEXT NOT NULL CHECK (approval_status IN ('pending','approved','rejected')),
  approved_at     INTEGER,
  approved_by     TEXT,
  updated_at      INTEGER NOT NULL,
  PRIMARY KEY (node_id, doc_id, hash)
);

CREATE TABLE signs (
  node_id    TEXT PRIMARY KEY REFERENCES nodes(node_id),
  state      TEXT NOT NULL CHECK (state IN ('free','in_use','forbidden')),
  set_by     TEXT,
  set_at     INTEGER NOT NULL,
  expires_at INTEGER
);

CREATE TABLE node_requests (
  id            TEXT PRIMARY KEY,                       -- 'nreq_' + ULID
  node_id       TEXT NOT NULL REFERENCES nodes(node_id),
  request_key   TEXT UNIQUE,
  kind          TEXT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('pending','approved','denied','withdrawn','expired')),
  payload_json  TEXT NOT NULL,
  response_json TEXT,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER,
  answered_at   INTEGER,
  answered_by   TEXT
);

CREATE TABLE snp_kill_switch (
  op_name             TEXT PRIMARY KEY,
  disabled            INTEGER NOT NULL DEFAULT 0,
  source_bundle_sha256 TEXT,
  updated_at          INTEGER NOT NULL
);

CREATE TABLE snp_bundle_state (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  spec_release     TEXT NOT NULL,
  protocol_major   INTEGER NOT NULL,
  protocol_minor   INTEGER NOT NULL,
  spec_patch       INTEGER NOT NULL,
  bundle_sha256    TEXT NOT NULL,
  verified_at      INTEGER NOT NULL,
  pinned_key_ids   TEXT NOT NULL,                       -- JSON array（埋込 PinnedKeys[]）
  next_server_key_id TEXT
);

-- Server SNP signing key (server_key of SNP v0.2.0 §3): ECDSA P-256 whose
-- key_id is the RFC 7638 JWK thumbprint. It is distinct from the E2EE key
-- (server_keys.e2ee_p256, purpose 'e2ee_p256') and the Ed25519 server key.
-- The private key is wrapped with the KEK using AAD
-- 'snp_server_p256|<key_id>|<kek_version>'.
CREATE TABLE snp_server_keys (
  key_id          TEXT PRIMARY KEY,                     -- RFC 7638 thumbprint (base64url)
  alg             TEXT NOT NULL DEFAULT 'ecdsa-p256-sha256' CHECK (alg = 'ecdsa-p256-sha256'),
  public_key      BLOB NOT NULL,                        -- SPKI DER
  private_key_enc BLOB NOT NULL,                        -- AES-256-GCM(KEK, PKCS#8)
  kek_version     INTEGER NOT NULL DEFAULT 1,
  status          TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at      INTEGER NOT NULL,
  rotated_at      INTEGER,
  revoked_at      INTEGER
);
CREATE UNIQUE INDEX ux_snp_server_keys_active ON snp_server_keys(status) WHERE status = 'active';
CREATE UNIQUE INDEX ux_snp_server_keys_next ON snp_server_keys(status) WHERE status = 'next';
