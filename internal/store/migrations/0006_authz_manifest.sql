-- 0006_authz_manifest.sql — PR-11 authorization engine, manifest / operation
-- approval, stops, guardrails, approvals, guides and node administration
-- (implementation-plan §2.3.5).
--
-- §2.3.5 tables created here: guardrails, stops, approvals, guides,
-- guide_proposals. principal_grants was created by 0004
-- (0004_console_oauth_admin.sql) and config_docs by 0001 (0001_init.sql);
-- both are reused unchanged. Earlier migrations (0001-0005) are not modified.
--
-- PR-11 additions on top of §2.3.4 (§2.3.5 does not spell them out; recorded
-- in the PR body as implementation decisions):
--   * nodes.auto_approve_pending — one-shot window opened by the pairing
--     approval (nodes.Approve). Only the first manifest PUT after a pairing
--     approval may auto-approve std.* operations whose operation_hash equals
--     the official definition hash (plan §1.5 #1). The flag is consumed in
--     the same transaction as that PUT; later manifests never auto-approve
--     and startup never backfills.
--   * node_events — idempotent non-job notifications from POST /node/v0/events
--     (SNP §10: all-or-nothing 256-event batches, deduplicated by event_id per
--     node_id).
--   * node_requests is rebuilt so request_key is idempotent per node_id
--     (SNP §10: "request_key is idempotent per node_id") instead of the
--     global UNIQUE(request_key) of 0005.
--   * ix_approvals_principal and ix_guides_source — listing indexes.

CREATE TABLE guardrails (
  id           TEXT PRIMARY KEY,                        -- 'gr_' + ULID
  kind         TEXT NOT NULL CHECK (kind IN ('deny_path','command_rule')),
  scope        TEXT NOT NULL CHECK (scope IN ('global','principal','node')),
  target_id    TEXT,
  pattern      TEXT NOT NULL,
  actions_json TEXT,
  priority     INTEGER NOT NULL DEFAULT 0,
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);
CREATE INDEX ix_guardrails_kind ON guardrails(kind, enabled, priority);

CREATE TABLE stops (
  id          TEXT PRIMARY KEY,                         -- 'stop_' + ULID
  scope       TEXT NOT NULL CHECK (scope IN ('all','principal','node','group','operation')),
  target_id   TEXT,
  reason      TEXT,
  created_at  INTEGER NOT NULL,
  created_by  TEXT NOT NULL,
  expires_at  INTEGER,
  released_at INTEGER,
  released_by TEXT
);
CREATE INDEX ix_stops_active ON stops(scope, target_id) WHERE released_at IS NULL;

CREATE TABLE approvals (
  id              TEXT PRIMARY KEY,                     -- 'apr_' + ULID
  principal_id    TEXT NOT NULL REFERENCES principals(id),
  kind            TEXT NOT NULL,                        -- command_run / window_input / dev_op / model / other
  node_id         TEXT,
  operation       TEXT,
  request_json    TEXT NOT NULL,
  request_hash    TEXT NOT NULL,                        -- approval content hash
  status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','approved','denied','expired','consumed')),
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  decided_at      INTEGER,
  decided_by      TEXT,
  decision_reason TEXT,
  consumed_at     INTEGER
);
CREATE INDEX ix_approvals_status ON approvals(status, expires_at);
CREATE INDEX ix_approvals_principal ON approvals(principal_id, created_at);

CREATE TABLE guides (
  id             TEXT PRIMARY KEY,                      -- 'gd_' + ULID
  title          TEXT NOT NULL,
  body           TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('approved','pending')),
  source_node_id TEXT,
  source_doc_id  TEXT,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);
CREATE INDEX ix_guides_status ON guides(status, updated_at);
CREATE INDEX ix_guides_source ON guides(source_node_id, source_doc_id);

CREATE TABLE guide_proposals (
  id           TEXT PRIMARY KEY,
  guide_id     TEXT,
  proposed_by  TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('pending','accepted','rejected')),
  created_at   INTEGER NOT NULL,
  decided_at   INTEGER,
  decided_by   TEXT
);
CREATE INDEX ix_guide_proposals_status ON guide_proposals(status, created_at);

-- One-shot auto-approval window opened by the pairing approval (§1.5 #1/#2).
ALTER TABLE nodes ADD COLUMN auto_approve_pending INTEGER NOT NULL DEFAULT 0;

-- Non-job notifications (POST /node/v0/events, SNP §10).
CREATE TABLE node_events (
  node_id      TEXT NOT NULL REFERENCES nodes(node_id),
  event_id     TEXT NOT NULL,
  type         TEXT NOT NULL CHECK (type IN ('state_changed','activity','log')),
  payload_json TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  PRIMARY KEY (node_id, event_id)
);

-- node_requests: request_key is idempotent per node_id (SNP §10).
CREATE TABLE node_requests_v2 (
  id            TEXT PRIMARY KEY,
  node_id       TEXT NOT NULL REFERENCES nodes(node_id),
  request_key   TEXT,
  kind          TEXT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('pending','approved','denied','withdrawn','expired')),
  payload_json  TEXT NOT NULL,
  response_json TEXT,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER,
  answered_at   INTEGER,
  answered_by   TEXT,
  UNIQUE (node_id, request_key)
);
INSERT INTO node_requests_v2 (id, node_id, request_key, kind, status, payload_json, response_json,
                               created_at, expires_at, answered_at, answered_by)
  SELECT id, node_id, request_key, kind, status, payload_json, response_json,
         created_at, expires_at, answered_at, answered_by FROM node_requests;
DROP TABLE node_requests;
ALTER TABLE node_requests_v2 RENAME TO node_requests;
CREATE INDEX ix_node_requests_node ON node_requests(node_id, status, created_at);
