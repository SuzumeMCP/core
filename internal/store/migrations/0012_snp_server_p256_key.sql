-- 0012_snp_server_p256_key.sql — H-01 / Q1: server_keys is the only server key
-- store. The SNP v0.2.0 HTTP-signature signing key (ECDSA P-256) is now
-- stored in server_keys with purpose 'snp_server_p256'; the legacy
-- snp_server_keys table is dropped.
--
-- SQLite cannot alter a CHECK constraint in place, so server_keys is rebuilt
-- exactly like 0010 rebuilt tokens: every existing row and the partial unique
-- index ux_server_keys_active are preserved and only the purpose CHECK grows
-- to include 'snp_server_p256'. Earlier migrations (0001-0011) are not
-- modified; their recorded checksums stay valid.
--
-- The legacy snp_server_keys rows are NOT copied: they used the RFC 7638 JWK
-- thumbprint as key_id and wrapped the private key with AAD
-- 'snp_server_p256|<thumbprint>|<kek_version>', while server_keys requires
-- key_id = 'sha256:' + hex(sha256(SPKI DER)) and AAD
-- 'purpose|key_id|kek_version'. A pre-release database that served with the
-- old auto-generated key therefore has no active snp_server_p256 row after
-- this migration; serve refuses to start (fail-closed, no auto-generation)
-- until the database is re-initialized with `suzumemcp init` on a fresh data
-- directory.

CREATE TABLE server_keys_new (
  key_id          TEXT PRIMARY KEY,
  purpose         TEXT NOT NULL CHECK (purpose IN
                    ('snp_pinned_contract','snp_server_ed25519','snp_server_p256','e2ee_p256','server_release_pin')),
  alg             TEXT NOT NULL CHECK (alg IN ('Ed25519','ECDSA_P256')),
  public_key      BLOB NOT NULL,
  private_key_enc BLOB,
  kek_version     INTEGER NOT NULL DEFAULT 1,
  status          TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at      INTEGER NOT NULL,
  not_after       INTEGER,
  rotated_at      INTEGER,
  revoked_at      INTEGER,
  revoked_reason  TEXT
);

INSERT INTO server_keys_new (key_id, purpose, alg, public_key, private_key_enc,
    kek_version, status, created_at, not_after, rotated_at, revoked_at, revoked_reason)
  SELECT key_id, purpose, alg, public_key, private_key_enc,
    kek_version, status, created_at, not_after, rotated_at, revoked_at, revoked_reason
  FROM server_keys;

DROP TABLE server_keys;
ALTER TABLE server_keys_new RENAME TO server_keys;

CREATE UNIQUE INDEX ux_server_keys_active ON server_keys(purpose) WHERE status = 'active';

DROP TABLE snp_server_keys;
