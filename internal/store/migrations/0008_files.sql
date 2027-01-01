-- 0008_files.sql — PR-13 virtual POSIX FS, CAS, share links, multipart uploads
-- (implementation-plan §2.3.7).
--
-- All seven tables of §2.3.7 are created here: blobs, folders, files,
-- share_links, share_hit_windows, uploads, upload_parts. Earlier migrations
-- (0001-0007) are not modified.

CREATE TABLE blobs (
  sha256           TEXT PRIMARY KEY,                    -- hex
  size             INTEGER NOT NULL,
  ref_count        INTEGER NOT NULL DEFAULT 0,
  created_at       INTEGER NOT NULL,
  last_accessed_at INTEGER
);

CREATE TABLE folders (
  path       TEXT PRIMARY KEY,                          -- '/server/docs'
  owner_id   TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE TABLE files (
  id          TEXT PRIMARY KEY,                         -- 'file_' + ULID（logical_id と同値）
  logical_id  TEXT NOT NULL,
  version     INTEGER NOT NULL,
  is_latest   INTEGER NOT NULL DEFAULT 1,
  folder_path TEXT NOT NULL,
  name        TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
  size        INTEGER NOT NULL,
  mime_type   TEXT NOT NULL,
  line_count  INTEGER,
  owner_id    TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  deleted_at  INTEGER,
  UNIQUE (logical_id, version)
);
CREATE UNIQUE INDEX ux_files_latest_name ON files(folder_path, name) WHERE is_latest = 1 AND deleted_at IS NULL;
CREATE INDEX ix_files_blob ON files(blob_sha256);

CREATE TABLE share_links (
  id                TEXT PRIMARY KEY,                   -- 'shr_' + ULID
  token_hash        TEXT NOT NULL UNIQUE,               -- SHA-256(token) hex
  file_id           TEXT NOT NULL REFERENCES files(id),
  max_hits          INTEGER NOT NULL DEFAULT 3,
  hits              INTEGER NOT NULL DEFAULT 0,
  max_total_bytes   INTEGER NOT NULL,                   -- file_size × max_hits
  transferred_bytes INTEGER NOT NULL DEFAULT 0,
  expires_at        INTEGER,
  revoked_at        INTEGER,
  created_by        TEXT NOT NULL,
  created_at        INTEGER NOT NULL,
  last_hit_at       INTEGER
);

CREATE TABLE share_hit_windows (
  token_hash    TEXT NOT NULL,
  ip_hash       TEXT NOT NULL,
  ua_hash       TEXT NOT NULL,
  window_start  INTEGER NOT NULL,                       -- floor(unix/30)*30
  hit_consumed  INTEGER NOT NULL DEFAULT 0,             -- 0→1 の遷移時に hits+1（30 秒窓＝1 ヒット）
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (token_hash, ip_hash, ua_hash, window_start)
) WITHOUT ROWID;

CREATE TABLE uploads (
  id             TEXT PRIMARY KEY,                      -- 'upl_' + ULID
  principal_id   TEXT NOT NULL,
  declared_size  INTEGER NOT NULL,
  sha256         TEXT,
  received_bytes INTEGER NOT NULL DEFAULT 0,
  next_part      INTEGER NOT NULL DEFAULT 1,
  status         TEXT NOT NULL CHECK (status IN ('open','completed','aborted','expired')),
  reserved_bytes INTEGER NOT NULL,                      -- declared_size（クォータ予約）
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL
);

CREATE TABLE upload_parts (
  upload_id   TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
  part_no     INTEGER NOT NULL,
  offset      INTEGER NOT NULL,
  size        INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  temp_path   TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (upload_id, part_no)
);
