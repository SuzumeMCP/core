-- 0013_e0_spec_align.sql — PR-E0: spec alignment for Q4 (A) and Q6 (A).
--
-- Q4 A (plan §2.3.4): node_e2ee.suite DEFAULT must match the spec value
-- 'DHKEM_P256_HKDF_SHA256/HKDF_SHA256/AES_256_GCM'. SQLite cannot alter a
-- column DEFAULT in place, so node_e2ee is rebuilt while every existing row
-- is preserved (same columns, constraints and comments as §2.3.4, plus the
-- Q6 additions supported / previous_kid / previous_key /
-- previous_key_expires_at). Earlier migrations (0001-0012) are not modified.
--
-- Q6 A (plan §2.3.6 "冪等の統一"): the ad-hoc plaintext table
-- mcp_idempotency (0011) is abolished; non-job MCP idempotency now uses
-- idempotency_keys (response_json_enc BLOB, AES-256-GCM under the KEK) so
-- that one (principal_id, key) namespace is shared with jobs and a plaintext
-- response is never stored.

CREATE TABLE node_e2ee_new (
  node_id               TEXT PRIMARY KEY REFERENCES nodes(node_id),
  public_key            BLOB,                           -- HPKE P-256 非圧縮点 65B
  kid                   TEXT,                           -- e2ee_key の key id
  suite                 TEXT NOT NULL DEFAULT 'DHKEM_P256_HKDF_SHA256/HKDF_SHA256/AES_256_GCM',
  policy                TEXT NOT NULL CHECK (policy IN ('off','prefer','require')),
  supported             INTEGER NOT NULL DEFAULT 0,     -- Node の supported 宣言（negotiation 用）
  previous_kid          TEXT,
  previous_key          BLOB,                           -- 旧 e2ee_key 非圧縮点（previous_key_expires_at までの復号用）
  previous_key_expires_at INTEGER,                      -- 300 秒猶予
  updated_at            INTEGER NOT NULL
);

INSERT INTO node_e2ee_new (node_id, public_key, kid, suite, policy, supported,
    previous_kid, previous_key, previous_key_expires_at, updated_at)
  SELECT node_id, public_key, kid, suite, policy, supported,
    previous_kid, previous_key, previous_key_expires_at, updated_at
  FROM node_e2ee;

DROP TABLE node_e2ee;
ALTER TABLE node_e2ee_new RENAME TO node_e2ee;

DROP TABLE mcp_idempotency;
