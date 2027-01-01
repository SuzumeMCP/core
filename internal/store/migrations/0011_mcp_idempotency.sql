-- 0011_mcp_idempotency.sql — PR-16 MCP Profile idempotency for tool calls
-- that do not create jobs (implementation-plan §3 PR-16 "idempotency_key").
--
-- Job-creating tools (command_run, node_call, ...) use the existing
-- idempotency_keys table through jobs.Enqueue. Server-side change tools
-- (mail_send, file_write, file_edit, file_share_create, board_post_create)
-- record their replayable response here with the same 24 hour TTL.
-- Earlier migrations (0001-0010) are not modified.

CREATE TABLE mcp_idempotency (
  principal_id   TEXT NOT NULL REFERENCES principals(id),
  key            TEXT NOT NULL,
  tool           TEXT NOT NULL,
  request_hash   TEXT NOT NULL,
  response_json  TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  PRIMARY KEY (principal_id, key)
);
CREATE INDEX ix_mcp_idempotency_expires ON mcp_idempotency(expires_at);
