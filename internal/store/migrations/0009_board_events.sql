-- 0009_board_events.sql — PR-14 Board / AI mail / attachments and the event
-- registry (implementation-plan §2.3.8, §2.3.9).
--
-- All nine tables of §2.3.8 and §2.3.9 are created here: board_schema,
-- board_threads, board_posts, mail_messages, attachments, stream_state,
-- events, event_cursors, rate_counters. Earlier migrations (0001-0008) are
-- not modified.

CREATE TABLE board_schema (
  id                       INTEGER PRIMARY KEY CHECK (id = 1),
  schema_name              TEXT NOT NULL DEFAULT 'suzumemcp.board/1',
  schema_version           TEXT NOT NULL,               -- 日付文字列 'YYYY-MM-DD'
  previous_schema_version  TEXT,
  updated_at               INTEGER NOT NULL
);

CREATE TABLE board_threads (
  id         TEXT PRIMARY KEY,                          -- 'thr_' + ULID
  title      TEXT NOT NULL,
  created_by TEXT NOT NULL,
  pinned_at  INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE TABLE board_posts (
  id         TEXT PRIMARY KEY,                          -- 'post_' + ULID
  thread_id  TEXT NOT NULL REFERENCES board_threads(id),
  author_id  TEXT NOT NULL,
  body       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER,
  deleted_at INTEGER
);
CREATE INDEX ix_posts_thread ON board_posts(thread_id, created_at);

CREATE TABLE mail_messages (
  id            TEXT PRIMARY KEY,                       -- 'mail_' + ULID
  from_principal TEXT NOT NULL,
  to_principals TEXT NOT NULL,                          -- JSON array
  subject       TEXT NOT NULL,
  body          TEXT NOT NULL,
  urgency       TEXT NOT NULL DEFAULT 'normal' CHECK (urgency IN ('low','normal','high','urgent')),
  notify_json   TEXT,
  refs_json     TEXT,
  thread_id     TEXT,
  created_at    INTEGER NOT NULL,
  deleted_at    INTEGER
);
CREATE INDEX ix_mail_created ON mail_messages(created_at);

CREATE TABLE attachments (
  id          TEXT PRIMARY KEY,                         -- 'att_' + ULID
  owner_id    TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
  filename    TEXT NOT NULL,
  mime_type   TEXT NOT NULL,
  size        INTEGER NOT NULL,
  message_id  TEXT REFERENCES mail_messages(id),
  post_id     TEXT REFERENCES board_posts(id),
  created_at  INTEGER NOT NULL,
  deleted_at  INTEGER
);

CREATE TABLE stream_state (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  stream_epoch     TEXT NOT NULL,                       -- 'ep_' + ULID（保持窓切れでローテート）
  min_retained_seq INTEGER NOT NULL DEFAULT 0,
  last_seq         INTEGER NOT NULL DEFAULT 0,
  updated_at       INTEGER NOT NULL
);

CREATE TABLE events (
  seq             INTEGER PRIMARY KEY,                  -- 単一ライターが Tx 内で last_seq+1 を払い出す
  stream_epoch    TEXT NOT NULL,
  type            TEXT NOT NULL CHECK (type IN
                    ('mail.received','board.updated','approval.resolved','job.finished','schema.changed')),
  visibility_json TEXT,                                 -- 例 {"all":true} / {"principals":["ai_..."]} / {"board":true}
  payload_json    TEXT NOT NULL,
  created_at      INTEGER NOT NULL
);
CREATE INDEX ix_events_type ON events(type, seq);

CREATE TABLE event_cursors (
  principal_id TEXT PRIMARY KEY,
  last_seq     INTEGER NOT NULL DEFAULT 0,
  stream_epoch TEXT
);

CREATE TABLE rate_counters (
  bucket       TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
) WITHOUT ROWID;

-- Initial Board schema version (docs/structured/meta.example.json:
-- board.schema_version = "2026-12-31"). The version is bumped through the
-- Console API, which emits schema.changed in the same transaction.
INSERT INTO board_schema (id, schema_name, schema_version, previous_schema_version, updated_at)
VALUES (1, 'suzumemcp.board/1', '2026-12-31', NULL, CAST(strftime('%s', 'now') AS INTEGER));
