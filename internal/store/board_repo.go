package store

import "context"

// Board domain SQL (moved from internal/board by PR-E2). Statements are
// constants with bound parameters only; nullable columns are COALESCEd and
// mapped back to nil pointers in the domain package.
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
	sqlBoardCountEvents      = `SELECT COUNT(*) FROM events`
)

func countScan(ctx context.Context, found bool, err error, n *int64) (int64, error) {
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	return *n, nil
}

// ---- DomainRead (Console aggregates) ----

// SchemaGet scans the board_schema row.
func (r *DomainRead) SchemaGet(ctx context.Context, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlSchemaSelect, nil, dest...)
}

// ThreadGet scans one live thread row.
func (r *DomainRead) ThreadGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlThreadGet, []any{id}, dest...)
}

// MailGet scans one live mail row.
func (r *DomainRead) MailGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlMailGet, []any{id}, dest...)
}

// ThreadList streams live threads (pinned first).
func (r *DomainRead) ThreadList(ctx context.Context, limit int, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlThreadList, []any{limit}, fn)
}

// PostListByThread streams the live posts of one thread in created_at order.
func (r *DomainRead) PostListByThread(ctx context.Context, threadID string, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlPostListByThread, []any{threadID}, fn)
}

// MailListAll streams live mail messages newest first.
func (r *DomainRead) MailListAll(ctx context.Context, limit int, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlMailListAll, []any{limit}, fn)
}

// AttachmentGet scans one live attachment row.
func (r *DomainRead) AttachmentGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlAttachmentGet, []any{id}, dest...)
}

// AttachmentListByMail streams the attachment ids of one message.
func (r *DomainRead) AttachmentListByMail(ctx context.Context, mailID string, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlAttachmentListByMail, []any{mailID}, fn)
}

func (r *DomainRead) count(ctx context.Context, query string, args []any) (int64, error) {
	var n int64
	found, err := r.queryRow(ctx, query, args, &n)
	return countScan(ctx, found, err, &n)
}

// CountThreadsLive returns COUNT(*) of live board_threads.
func (r *DomainRead) CountThreadsLive(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountThreadsLive, nil)
}

// CountPostsLive returns COUNT(*) of live board_posts.
func (r *DomainRead) CountPostsLive(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountPostsLive, nil)
}

// CountMailLive returns COUNT(*) of live mail_messages.
func (r *DomainRead) CountMailLive(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountMailLive, nil)
}

// CountAttachmentsLive returns COUNT(*) of live attachments.
func (r *DomainRead) CountAttachmentsLive(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountAttachmentsLive, nil)
}

// CountEvents returns COUNT(*) of the events table.
func (r *DomainRead) CountEvents(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlBoardCountEvents, nil)
}

// CountPendingApprovals returns the number of pending approvals.
func (r *DomainRead) CountPendingApprovals(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountPendingApprovals, nil)
}

// CountActiveStops returns the number of active stops at now.
func (r *DomainRead) CountActiveStops(ctx context.Context, now int64) (int64, error) {
	return r.count(ctx, sqlCountActiveStops, []any{now})
}

// CountActiveNodes returns the number of active nodes.
func (r *DomainRead) CountActiveNodes(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountActiveNodes, nil)
}

// CountActivePrincipals returns the number of active principals.
func (r *DomainRead) CountActivePrincipals(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountActivePrincipals, nil)
}

// CountPendingPairings returns the number of committed/revealed pairings.
func (r *DomainRead) CountPendingPairings(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountPendingPairings, nil)
}

// CountNodesUndeclared returns active nodes without a manifest hash.
func (r *DomainRead) CountNodesUndeclared(ctx context.Context) (int64, error) {
	return r.count(ctx, sqlCountNodesUndeclared, nil)
}

// ---- DomainTx (writes) ----

// SchemaGet scans the board_schema row inside the write transaction.
func (t *DomainTx) SchemaGet(ctx context.Context, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlSchemaSelect, nil, dest...)
}

// SchemaUpdate bumps board_schema.schema_version.
func (t *DomainTx) SchemaUpdate(ctx context.Context, previous, version string, now int64) (int64, error) {
	return t.exec(ctx, sqlSchemaUpdate, previous, version, now)
}

// ThreadInsert inserts one board_threads row.
func (t *DomainTx) ThreadInsert(ctx context.Context, id, title, createdBy string, now int64) (int64, error) {
	return t.exec(ctx, sqlThreadInsert, id, title, createdBy, now, now)
}

// ThreadGet scans one live thread row.
func (t *DomainTx) ThreadGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlThreadGet, []any{id}, dest...)
}

// ThreadUpdate updates the title / pinned_at of a live thread.
func (t *DomainTx) ThreadUpdate(ctx context.Context, title string, pinnedAt any, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlThreadUpdate, title, pinnedAt, now, id)
}

// ThreadTouch bumps board_threads.updated_at.
func (t *DomainTx) ThreadTouch(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlThreadTouch, now, id)
}

// ThreadSoftDelete soft-deletes a live thread.
func (t *DomainTx) ThreadSoftDelete(ctx context.Context, deletedAt, updatedAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlThreadSoftDelete, deletedAt, updatedAt, id)
}

// PostInsert inserts one board_posts row.
func (t *DomainTx) PostInsert(ctx context.Context, id, threadID, authorID, body string, now int64) (int64, error) {
	return t.exec(ctx, sqlPostInsert, id, threadID, authorID, body, now)
}

// PostGet scans one live post row.
func (t *DomainTx) PostGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlPostGet, []any{id}, dest...)
}

// PostSoftDelete soft-deletes a live post.
func (t *DomainTx) PostSoftDelete(ctx context.Context, deletedAt, updatedAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlPostSoftDelete, deletedAt, updatedAt, id)
}

// PostsOfThreadDelete soft-deletes every live post of a thread.
func (t *DomainTx) PostsOfThreadDelete(ctx context.Context, deletedAt, updatedAt int64, threadID string) (int64, error) {
	return t.exec(ctx, sqlPostsOfThreadDelete, deletedAt, updatedAt, threadID)
}

// MailInsert inserts one mail_messages row.
func (t *DomainTx) MailInsert(ctx context.Context, id, from, toJSON, subject, body, urgency string, notifyJSON, refsJSON, threadID any, createdAt int64) (int64, error) {
	return t.exec(ctx, sqlMailInsert, id, from, toJSON, subject, body, urgency, notifyJSON, refsJSON, threadID, createdAt)
}

// MailGet scans one live mail row.
func (t *DomainTx) MailGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlMailGet, []any{id}, dest...)
}

// MailSoftDelete soft-deletes a live mail row.
func (t *DomainTx) MailSoftDelete(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlMailSoftDelete, now, id)
}

// BlobEnsure inserts a blob row or increments its ref_count.
func (t *DomainTx) BlobEnsure(ctx context.Context, sha string, size, now int64) (int64, error) {
	return t.exec(ctx, sqlBlobEnsure, sha, size, now)
}

// BlobRelease decrements the ref_count of a blob.
func (t *DomainTx) BlobRelease(ctx context.Context, sha string) (int64, error) {
	return t.exec(ctx, sqlBlobRelease, sha)
}

// AttachmentInsert inserts one attachments row.
func (t *DomainTx) AttachmentInsert(ctx context.Context, id, ownerID, blobSHA, filename, mimeType string, size int64, messageID, postID any, createdAt int64) (int64, error) {
	return t.exec(ctx, sqlAttachmentInsert, id, ownerID, blobSHA, filename, mimeType, size, messageID, postID, createdAt)
}

// AttachmentGet scans one live attachment row.
func (t *DomainTx) AttachmentGet(ctx context.Context, id string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlAttachmentGet, []any{id}, dest...)
}

// AttachmentSoftDelete soft-deletes an attachment row.
func (t *DomainTx) AttachmentSoftDelete(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlAttachmentSoftDelete, now, id)
}

// AttachmentLink links an unlinked attachment to a mail message.
func (t *DomainTx) AttachmentLink(ctx context.Context, mailID, attID string) (int64, error) {
	return t.exec(ctx, sqlAttachmentLink, mailID, attID)
}

// PrincipalStatus scans principals.status for id.
func (t *DomainTx) PrincipalStatus(ctx context.Context, id string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlPrincipalStatus, []any{id}, dest...)
}

// RateIncrement increments the fixed-window rate counter and scans the new
// count.
func (t *DomainTx) RateIncrement(ctx context.Context, bucket string, windowStart int64, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlRateIncrement, []any{bucket, windowStart}, dest...)
}
