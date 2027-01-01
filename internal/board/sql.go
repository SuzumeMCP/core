package board

// Constant SQL text owned by this package (executed through store.DomainTx /
// store.DomainRead; database/sql stays inside internal/store). Every query
// uses bound parameters; nullable columns are COALESCEd and mapped back to
// nil pointers in Go.
const (
	// ---- board_schema ----
	sqlSchemaSelect = `SELECT schema_name, schema_version, COALESCE(previous_schema_version,''), updated_at
FROM board_schema WHERE id = 1`

	sqlSchemaUpdate = `UPDATE board_schema
SET previous_schema_version = ?, schema_version = ?, updated_at = ?
WHERE id = 1`

	// ---- board_threads ----
	sqlThreadInsert = `INSERT INTO board_threads (id, title, created_by, pinned_at, created_at, updated_at)
VALUES (?, ?, ?, NULL, ?, ?)`

	sqlThreadColumns = `id, title, created_by, COALESCE(pinned_at,0), created_at, updated_at`

	sqlThreadGet = `SELECT id, title, created_by, COALESCE(pinned_at,0), created_at, updated_at
FROM board_threads WHERE id = ? AND deleted_at IS NULL`

	sqlThreadList = `SELECT id, title, created_by, COALESCE(pinned_at,0), created_at, updated_at
FROM board_threads WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NULL) ASC, COALESCE(pinned_at, 0) DESC, updated_at DESC, id ASC LIMIT ?`

	sqlThreadUpdate = `UPDATE board_threads
SET title = ?, pinned_at = ?, updated_at = ?
WHERE id = ? AND deleted_at IS NULL`

	sqlThreadTouch = `UPDATE board_threads SET updated_at = ? WHERE id = ? AND deleted_at IS NULL`

	sqlThreadSoftDelete = `UPDATE board_threads SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL`

	// ---- board_posts ----
	sqlPostInsert = `INSERT INTO board_posts (id, thread_id, author_id, body, created_at, updated_at, deleted_at)
VALUES (?, ?, ?, ?, ?, NULL, NULL)`

	sqlPostGet = `SELECT id, thread_id, author_id, body, created_at, COALESCE(updated_at,0)
FROM board_posts WHERE id = ? AND deleted_at IS NULL`

	sqlPostListByThread = `SELECT id, thread_id, author_id, body, created_at, COALESCE(updated_at,0)
FROM board_posts WHERE thread_id = ? AND deleted_at IS NULL ORDER BY created_at ASC, id ASC`

	sqlPostSoftDelete = `UPDATE board_posts SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL`

	sqlPostsOfThreadDelete = `UPDATE board_posts SET deleted_at = ?, updated_at = ? WHERE thread_id = ? AND deleted_at IS NULL`

	// ---- mail_messages ----
	sqlMailInsert = `INSERT INTO mail_messages
(id, from_principal, to_principals, subject, body, urgency, notify_json, refs_json, thread_id, created_at, deleted_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`

	sqlMailColumns = `id, from_principal, to_principals, subject, body, urgency,
COALESCE(notify_json,''), COALESCE(refs_json,''), COALESCE(thread_id,''), created_at`

	sqlMailGet = `SELECT ` + `id, from_principal, to_principals, subject, body, urgency,
COALESCE(notify_json,''), COALESCE(refs_json,''), COALESCE(thread_id,''), created_at` + `
FROM mail_messages WHERE id = ? AND deleted_at IS NULL`

	sqlMailListAll = `SELECT ` + `id, from_principal, to_principals, subject, body, urgency,
COALESCE(notify_json,''), COALESCE(refs_json,''), COALESCE(thread_id,''), created_at` + `
FROM mail_messages WHERE deleted_at IS NULL ORDER BY created_at DESC, id DESC LIMIT ?`

	sqlMailSoftDelete = `UPDATE mail_messages SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL`

	// ---- attachments ----
	sqlBlobEnsure = `INSERT INTO blobs (sha256, size, ref_count, created_at, last_accessed_at)
VALUES (?, ?, 1, ?, NULL)
ON CONFLICT(sha256) DO UPDATE SET ref_count = ref_count + 1`

	sqlBlobRelease = `UPDATE blobs SET ref_count = ref_count - 1 WHERE sha256 = ? AND ref_count > 0`

	sqlAttachmentInsert = `INSERT INTO attachments
(id, owner_id, blob_sha256, filename, mime_type, size, message_id, post_id, created_at, deleted_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`

	sqlAttachmentColumns = `id, owner_id, blob_sha256, filename, mime_type, size,
COALESCE(message_id,''), COALESCE(post_id,''), created_at`

	sqlAttachmentGet = `SELECT ` + `id, owner_id, blob_sha256, filename, mime_type, size,
COALESCE(message_id,''), COALESCE(post_id,''), created_at` + `
FROM attachments WHERE id = ? AND deleted_at IS NULL`

	sqlAttachmentListByMail = `SELECT id FROM attachments WHERE message_id = ? AND deleted_at IS NULL ORDER BY created_at ASC, id ASC`

	sqlAttachmentSoftDelete = `UPDATE attachments SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL`

	sqlAttachmentLink = `UPDATE attachments SET message_id = ? WHERE id = ? AND deleted_at IS NULL AND message_id IS NULL`

	// ---- principals (recipient validation happens inside the same Tx) ----
	sqlPrincipalStatus = `SELECT status FROM principals WHERE id = ?`

	// ---- rate_counters ----
	sqlRateIncrement = `INSERT INTO rate_counters (bucket, window_start, count) VALUES (?, ?, 1)
ON CONFLICT(bucket, window_start) DO UPDATE SET count = count + 1
RETURNING count`

	// ---- Console simple aggregations ----
	sqlCountActiveStops = `SELECT COUNT(*) FROM stops
WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`
	sqlCountPendingApprovals = `SELECT COUNT(*) FROM approvals WHERE status = 'pending'`
	sqlCountActiveNodes      = `SELECT COUNT(*) FROM nodes WHERE status = 'active'`
	sqlCountActivePrincipals = `SELECT COUNT(*) FROM principals WHERE status = 'active'`
	sqlCountPendingPairings  = `SELECT COUNT(*) FROM node_pairings WHERE status IN ('committed','revealed')`
	sqlCountNodesUndeclared  = `SELECT COUNT(*) FROM nodes WHERE status = 'active' AND COALESCE(manifest_hash, '') = ''`
	sqlCountThreadsLive      = `SELECT COUNT(*) FROM board_threads WHERE deleted_at IS NULL`
	sqlCountPostsLive        = `SELECT COUNT(*) FROM board_posts WHERE deleted_at IS NULL`
	sqlCountMailLive         = `SELECT COUNT(*) FROM mail_messages WHERE deleted_at IS NULL`
	sqlCountAttachmentsLive  = `SELECT COUNT(*) FROM attachments WHERE deleted_at IS NULL`
)
