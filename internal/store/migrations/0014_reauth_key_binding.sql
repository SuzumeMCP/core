-- 0014_reauth_key_binding.sql — PR-S3: reauth token binding for per-request
-- device-key authentication (plan §2.3.3).
--
-- reauth_tokens gains key_id (the authenticating device key's
-- device_keys.key_id) and session_id becomes nullable. A reauth token is
-- bound either to a Cookie session (session_id, key_id NULL) or to a
-- non-Cookie per-request device-key authentication (session_id NULL, key_id),
-- never both and never neither:
--   CHECK ((session_id IS NOT NULL AND key_id IS NULL)
--       OR (session_id IS NULL AND key_id IS NOT NULL))
--
-- SQLite cannot relax NOT NULL or add a table CHECK in place, so the table is
-- rebuilt and every existing row (all Cookie-session bound, key_id NULL) is
-- copied unchanged. key_id deliberately carries no FOREIGN KEY to
-- device_keys(key_id): a device key can be deleted while a reauth token that
-- names it is still inside its 7-day sweep retention, and that delete must
-- not fail. ix_reauth_lookup is recreated after the rebuild.

CREATE TABLE reauth_tokens_new (
  id                 TEXT PRIMARY KEY,
  token_hash         TEXT NOT NULL UNIQUE,              -- SHA-256(reauth_token) hex
  admin_principal_id TEXT NOT NULL REFERENCES principals(id),
  session_id         TEXT REFERENCES console_sessions(id), -- Cookie セッション束縛（Cookie 時必須）
  key_id             TEXT,                              -- 非 Cookie 端末鍵束縛（device_keys.key_id）
  action_scope       TEXT NOT NULL,                     -- oauth.decide / keys.manage / stops.release / ...
  mode               TEXT NOT NULL CHECK (mode IN ('single_use','scope_reusable')),
  target_id          TEXT,                              -- single_use は NOT NULL
  created_at         INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,                  -- 既定 300 秒
  consumed_at        INTEGER,
  CHECK (mode != 'single_use' OR target_id IS NOT NULL),
  CHECK ((session_id IS NOT NULL AND key_id IS NULL)
      OR (session_id IS NULL AND key_id IS NOT NULL))
);

INSERT INTO reauth_tokens_new
    (id, token_hash, admin_principal_id, session_id, key_id, action_scope, mode, target_id, created_at, expires_at, consumed_at)
  SELECT id, token_hash, admin_principal_id, session_id, NULL, action_scope, mode, target_id, created_at, expires_at, consumed_at
    FROM reauth_tokens;

DROP TABLE reauth_tokens;
ALTER TABLE reauth_tokens_new RENAME TO reauth_tokens;

CREATE INDEX ix_reauth_lookup ON reauth_tokens(admin_principal_id, action_scope, expires_at);
