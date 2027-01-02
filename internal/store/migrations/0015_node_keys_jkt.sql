-- 0015_node_keys_jkt.sql — add node_keys.jkt (RFC 7638 JWK thumbprint).
--
-- The Node HTTP-signature wire `keyid` is the RFC 7638 JWK thumbprint of the
-- node_key (SNP v0.2.0 SPEC §4), the same value stored for device keys in
-- device_keys.jkt. node_keys.key_id keeps its existing meaning from plan
-- §2.3.4: 'sha256:' + hex(SHA-256(SPKI DER)). jkt is NOT NULL and UNIQUE
-- (ux_node_keys_jkt), so a key can never be bound to two nodes.
--
-- SQLite cannot add a NOT NULL UNIQUE column in place, so node_keys is
-- rebuilt with every existing row preserved. Pre-release rows created before
-- this migration have no stored thumbprint and SQL cannot derive RFC 7638
-- from public_key; they receive a unique non-thumbprint placeholder
-- 'legacy:<rowid>' (a real thumbprint is 43 base64url characters, never
-- starting with 'legacy:'). New rows always store the real thumbprint.
-- ux_node_keys_active is recreated after the rebuild. Earlier migrations
-- (0001-0014) are not modified.

CREATE TABLE node_keys_new (
  node_id    TEXT NOT NULL REFERENCES nodes(node_id),
  key_id     TEXT NOT NULL,                             -- 'sha256:' + hex(SPKI)
  jkt        TEXT NOT NULL,                             -- RFC 7638 JWK thumbprint (wire HTTP-signature keyid)
  public_key BLOB NOT NULL,                             -- ECDSA P-256 SPKI
  alg        TEXT NOT NULL DEFAULT 'ecdsa-p256-sha256',
  status     TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
  created_at INTEGER NOT NULL,
  rotated_at INTEGER,
  revoked_at INTEGER,
  PRIMARY KEY (node_id, key_id)
);

INSERT INTO node_keys_new (node_id, key_id, jkt, public_key, alg, status, created_at, rotated_at, revoked_at)
  SELECT node_id, key_id, 'legacy:' || rowid, public_key, alg, status, created_at, rotated_at, revoked_at
    FROM node_keys;

DROP TABLE node_keys;
ALTER TABLE node_keys_new RENAME TO node_keys;

CREATE UNIQUE INDEX ux_node_keys_active ON node_keys(node_id) WHERE status = 'active';
CREATE UNIQUE INDEX ux_node_keys_jkt ON node_keys(jkt);
