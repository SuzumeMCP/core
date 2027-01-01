-- 0010_dav_app_passwords.sql — PR-15 read-only WebDAV /dav/ app passwords
-- (implementation-plan §3 PR-15, spec-oauth-and-files.md "RO WebDAV").
--
-- DAV app passwords are scope-limited static_bearer principal tokens with the
-- dedicated audience 'dav' and scope 'dav.read'. The tokens table was created
-- by 0002_oauth.sql with a CHECK constraint that only allowed
-- ('access','refresh','static_bearer' -> audience 'mcp','api','board','console');
-- SQLite cannot alter a CHECK constraint in place, so the table is rebuilt
-- with the extended audience list and an optional human-readable label column
-- (used by the Console app-password API to name a password). Every existing
-- row, index and foreign key is preserved. Earlier migrations (0001-0009) are
-- not modified.

CREATE TABLE tokens_new (
  id              TEXT PRIMARY KEY,
  token_hash      TEXT NOT NULL UNIQUE,
  token_type      TEXT NOT NULL CHECK (token_type IN ('access','refresh','static_bearer')),
  family_id       TEXT REFERENCES token_families(family_id),
  parent_token_id TEXT REFERENCES tokens_new(id),
  client_id       TEXT,
  principal_id    TEXT NOT NULL REFERENCES principals(id),
  audience        TEXT NOT NULL CHECK (audience IN ('mcp','api','board','console','dav')),
  scope           TEXT NOT NULL DEFAULT '',
  cnf_jkt         TEXT,
  issued_at       INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  used_at         INTEGER,
  revoked_at      INTEGER,
  revoked_reason  TEXT,
  label           TEXT
);

INSERT INTO tokens_new (id, token_hash, token_type, family_id, parent_token_id, client_id,
    principal_id, audience, scope, cnf_jkt, issued_at, expires_at, used_at, revoked_at, revoked_reason)
  SELECT id, token_hash, token_type, family_id, parent_token_id, client_id,
    principal_id, audience, scope, cnf_jkt, issued_at, expires_at, used_at, revoked_at, revoked_reason
  FROM tokens;

DROP TABLE tokens;
ALTER TABLE tokens_new RENAME TO tokens;

CREATE INDEX ix_tokens_family ON tokens(family_id);
CREATE INDEX ix_tokens_principal ON tokens(principal_id, audience);
CREATE INDEX ix_tokens_expires ON tokens(expires_at);
