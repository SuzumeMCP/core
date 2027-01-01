-- 0007_jobs.sql — PR-12 job queue, events, chunked content, exclusive locks,
-- live sessions and idempotency keys (implementation-plan §2.3.6).
--
-- All six tables of §2.3.6 are created here: jobs, job_events,
-- job_content_chunks, exclusive_locks, job_live_sessions, idempotency_keys.
-- approvals was created by 0006 (0006_authz_manifest.sql) and is reused
-- unchanged. Earlier migrations (0001-0006) are not modified.

CREATE TABLE jobs (
  id                     TEXT PRIMARY KEY,              -- 'job_' + ULID
  principal_id           TEXT NOT NULL REFERENCES principals(id),
  node_id                TEXT NOT NULL REFERENCES nodes(node_id),
  target_id              TEXT,
  operation              TEXT NOT NULL,
  operation_hash         TEXT NOT NULL,
  args_json              TEXT NOT NULL,
  args_hash              TEXT NOT NULL,
  timeout_sec            INTEGER NOT NULL,
  ack_within_sec         INTEGER NOT NULL,
  state                  TEXT NOT NULL CHECK (state IN
                           ('queued','delivered','acked','running','succeeded','failed','cancelled','expired','unknown')),
  live                   INTEGER NOT NULL DEFAULT 0,
  fps                    INTEGER CHECK (fps IS NULL OR fps BETWEEN 1 AND 10),
  max_frames             INTEGER,
  exclusive_key          TEXT,
  approval_id            TEXT REFERENCES approvals(id),
  idempotency_key        TEXT,
  result_state           TEXT CHECK (result_state IN ('succeeded','failed','cancelled','unknown')),
  result_json            TEXT,
  error_code             TEXT,
  content_total_bytes    INTEGER NOT NULL DEFAULT 0,
  content_received_bytes INTEGER NOT NULL DEFAULT 0,
  content_sha256         TEXT,
  events_bytes           INTEGER NOT NULL DEFAULT 0,
  event_count            INTEGER NOT NULL DEFAULT 0,
  frame_count            INTEGER NOT NULL DEFAULT 0,
  last_frame_seq         INTEGER,
  created_at             INTEGER NOT NULL,
  delivered_at           INTEGER,
  ack_deadline_at        INTEGER,
  acked_at               INTEGER,
  started_at             INTEGER,
  finished_at            INTEGER,
  lease_expires_at       INTEGER                        -- 30 秒アイドルリース（当該ジョブの events/content/live で延長）
);
CREATE INDEX ix_jobs_node_state ON jobs(node_id, state, created_at);
CREATE INDEX ix_jobs_principal ON jobs(principal_id, created_at);
CREATE INDEX ix_jobs_ack_deadline ON jobs(state, ack_deadline_at);
CREATE INDEX ix_jobs_idem ON jobs(principal_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE job_events (
  job_id     TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  seq        INTEGER NOT NULL,
  type       TEXT NOT NULL CHECK (type IN ('output','progress','model_delta','log')),
  stream     TEXT,
  encoding   TEXT NOT NULL CHECK (encoding IN ('utf8','base64')),
  charset    TEXT,
  data       BLOB,
  meta_json  TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (job_id, seq)
);

CREATE TABLE job_content_chunks (
  job_id      TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  direction   TEXT NOT NULL CHECK (direction IN ('upload','download')),
  chunk_no    INTEGER NOT NULL,
  offset      INTEGER NOT NULL,
  length      INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  temp_path   TEXT,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (job_id, direction, chunk_no)
);

CREATE TABLE exclusive_locks (
  lock_key        TEXT PRIMARY KEY,                     -- '<group>|<target_id or "">'
  job_id          TEXT NOT NULL REFERENCES jobs(id),
  acquired_at     INTEGER NOT NULL,
  lease_expires_at INTEGER NOT NULL
);

CREATE TABLE job_live_sessions (
  job_id         TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
  fps            INTEGER NOT NULL CHECK (fps BETWEEN 1 AND 10),
  max_frames     INTEGER,
  tokens         REAL NOT NULL,                         -- トークンバケット残量（1 秒あたり fps、バースト許容）
  last_refill_at INTEGER NOT NULL,
  frames_sent    INTEGER NOT NULL DEFAULT 0,
  last_frame_at  INTEGER,
  stopped_reason TEXT,
  started_at     INTEGER NOT NULL,
  ended_at       INTEGER
);

CREATE TABLE idempotency_keys (
  principal_id     TEXT NOT NULL REFERENCES principals(id),
  key              TEXT NOT NULL,
  endpoint         TEXT NOT NULL,                       -- 'mcp:file_write' 等
  request_hash     TEXT NOT NULL,                       -- 同一キー＋別引数は SV_REQ401
  response_status  INTEGER,
  response_json_enc BLOB,                               -- 機微でない応答のみ（AES-256-GCM 暗号化保存）
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,                    -- +24 時間
  PRIMARY KEY (principal_id, key)
);
CREATE INDEX ix_idem_expires ON idempotency_keys(expires_at);
