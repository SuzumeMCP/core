-- 0004_console_oauth_admin.sql — Console OAuth administration schema (PR-08).
--
-- DDL mirrors docs/suzumemcp-server-implementation-plan.md §2.3.5 for the
-- principal_grants table. The other tables used by PR-08 (oauth_clients,
-- oauth_authorize_requests, tokens, token_families, console_sessions,
-- reauth_tokens, auth_failures, principals) were created by 0001-0003.
--
-- principal_grants is introduced here because the PR-08 Console API exposes
-- GET/PUT /console/v0/principals/{id}/grants with ETag If-Match optimistic
-- locking; PR-11 (authz/guardrails migration) reuses this table unchanged.

CREATE TABLE principal_grants (
  principal_id TEXT PRIMARY KEY REFERENCES principals(id),
  version      INTEGER NOT NULL DEFAULT 1,
  etag         TEXT NOT NULL,                           -- '"<version>"'
  rules_json   TEXT NOT NULL,                           -- [{resource, pattern, effect: allow|deny|approve, ...}]
  updated_at   INTEGER NOT NULL,
  updated_by   TEXT
);
