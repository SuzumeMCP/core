package store

import "context"

// Files domain SQL (moved from internal/files by PR-E2: sql.go, upload.go,
// share.go, dav.go and the inline statements in cas.go / process.go).
// Statements are constants with bound parameters only.
const (
	fileColumns = `f.id, f.logical_id, f.version, f.is_latest, f.folder_path, f.name,
		f.blob_sha256, f.size, f.mime_type, COALESCE(f.line_count,0), f.owner_id,
		f.created_at, f.updated_at, COALESCE(f.deleted_at,0)`

	sqlBlobGet      = `SELECT sha256, size, ref_count, created_at, COALESCE(last_accessed_at,0) FROM blobs WHERE sha256 = ?`
	sqlBlobInsert   = `INSERT INTO blobs (sha256, size, ref_count, created_at) VALUES (?, ?, 0, ?)`
	sqlBlobRefCount = `UPDATE blobs SET ref_count = (SELECT COUNT(*) FROM files WHERE blob_sha256 = ?),
		last_accessed_at = ? WHERE sha256 = ?`
	sqlBlobSum      = `SELECT COALESCE(SUM(size),0) FROM blobs`
	sqlBlobCount    = `SELECT COUNT(*) FROM blobs`
	sqlBlobTouch    = `UPDATE blobs SET last_accessed_at = ? WHERE sha256 = ?`
	sqlUploadResSum = `SELECT COALESCE(SUM(reserved_bytes),0) FROM uploads WHERE status = 'open'`

	sqlFolderEnsure = `INSERT OR IGNORE INTO folders (path, owner_id, created_at) VALUES (?, ?, ?)`
	sqlFolderCount  = `SELECT COUNT(*) FROM folders WHERE deleted_at IS NULL`

	sqlFileLatestByName = `SELECT ` + fileColumns + ` FROM files f
		WHERE f.folder_path = ? AND f.name = ? AND f.is_latest = 1 AND f.deleted_at IS NULL`
	sqlFileGet         = `SELECT ` + fileColumns + ` FROM files f WHERE f.id = ?`
	sqlFileMaxVersion  = `SELECT COALESCE(MAX(version),0) FROM files WHERE logical_id = ?`
	sqlFileClearLatest = `UPDATE files SET is_latest = 0 WHERE logical_id = ? AND is_latest = 1`
	sqlFileInsert      = `INSERT INTO files (id, logical_id, version, is_latest, folder_path, name,
		blob_sha256, size, mime_type, line_count, owner_id, created_at, updated_at, deleted_at)
		VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
	sqlFileVersions = `SELECT ` + fileColumns + ` FROM files f WHERE f.logical_id = ? ORDER BY f.version DESC LIMIT 500`
	sqlFileList     = `SELECT ` + fileColumns + ` FROM files f
		WHERE f.is_latest = 1 AND (? = 1 OR f.deleted_at IS NULL)
		AND (? = '' OR f.folder_path = ? OR substr(f.folder_path, 1, length(?) + 1) = ? || '/')
		ORDER BY f.updated_at DESC, f.id DESC LIMIT ?`
	sqlFileListAll = `SELECT ` + fileColumns + ` FROM files f
		WHERE f.version = (SELECT MAX(f2.version) FROM files f2 WHERE f2.logical_id = f.logical_id)
		AND (? = 1 OR f.deleted_at IS NULL)
		AND (? = '' OR f.folder_path = ? OR substr(f.folder_path, 1, length(?) + 1) = ? || '/')
		ORDER BY f.updated_at DESC, f.id DESC LIMIT ?`
	sqlFileDeleteLogical = `UPDATE files SET is_latest = 0, deleted_at = ? WHERE logical_id = ? AND deleted_at IS NULL`
	sqlFileCounts        = `SELECT COUNT(*) FILTER (WHERE is_latest = 1 AND deleted_at IS NULL),
		COUNT(*) FILTER (WHERE deleted_at IS NULL) FROM files`
	sqlFileProbeMeta = `SELECT name, mime_type FROM files WHERE blob_sha256 = ? AND deleted_at IS NULL
		ORDER BY is_latest DESC, updated_at DESC LIMIT 1`
	sqlFileSetName = `UPDATE files SET name = ? WHERE id = ?`

	// ---- uploads ----
	uploadColumns = `id, principal_id, declared_size, COALESCE(sha256,''), received_bytes, next_part,
		status, reserved_bytes, created_at, updated_at, expires_at`

	sqlUploadInsert = `INSERT INTO uploads (id, principal_id, declared_size, sha256, received_bytes,
		next_part, status, reserved_bytes, created_at, updated_at, expires_at)
		VALUES (?, ?, ?, ?, 0, 1, 'open', ?, ?, ?, ?)`
	sqlUploadGet  = `SELECT ` + uploadColumns + ` FROM uploads WHERE id = ?`
	sqlUploadList = `SELECT ` + uploadColumns + ` FROM uploads
		WHERE (? = '' OR status = ?) ORDER BY created_at DESC, id DESC LIMIT 500`
	sqlUploadPartInsert = `INSERT INTO upload_parts (upload_id, part_no, offset, size, sha256, temp_path, received_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`
	sqlUploadPartsList = `SELECT part_no, offset, size, sha256, temp_path FROM upload_parts
		WHERE upload_id = ? ORDER BY part_no`
	sqlUploadAdvance = `UPDATE uploads SET received_bytes = received_bytes + ?, next_part = next_part + 1,
		updated_at = ? WHERE id = ? AND status = 'open' AND next_part = ? AND received_bytes = ?`
	sqlUploadComplete = `UPDATE uploads SET status = 'completed', sha256 = ?, received_bytes = ?,
		updated_at = ? WHERE id = ? AND status = 'open'`
	sqlUploadAbort     = `UPDATE uploads SET status = 'aborted', updated_at = ? WHERE id = ? AND status = 'open'`
	sqlUploadExpire    = `UPDATE uploads SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'open'`
	sqlUploadPartsDel  = `DELETE FROM upload_parts WHERE upload_id = ?`
	sqlUploadExpireDue = `UPDATE uploads SET status = 'expired', updated_at = ?
		WHERE status = 'open' AND expires_at <= ?`
	sqlUploadExpiredIDs = `SELECT id FROM uploads WHERE status = 'expired' AND updated_at = ?`
	sqlUploadPartsCount = `SELECT COUNT(*) FROM upload_parts WHERE upload_id = ?`

	// ---- share links ----
	shareColumns = `id, token_hash, file_id, max_hits, hits, max_total_bytes, transferred_bytes,
		COALESCE(expires_at,0), COALESCE(revoked_at,0), created_by, created_at, COALESCE(last_hit_at,0)`

	sqlShareInsert = `INSERT INTO share_links (id, token_hash, file_id, max_hits, hits, max_total_bytes,
		transferred_bytes, expires_at, revoked_at, created_by, created_at, last_hit_at)
		VALUES (?, ?, ?, ?, 0, ?, 0, ?, NULL, ?, ?, NULL)`
	sqlShareByTokenHash = `SELECT ` + shareColumns + ` FROM share_links WHERE token_hash = ?`
	sqlShareGet         = `SELECT ` + shareColumns + ` FROM share_links WHERE id = ?`
	sqlShareList        = `SELECT ` + shareColumns + ` FROM share_links ORDER BY created_at DESC, id DESC LIMIT 500`
	sqlShareRevoke      = `UPDATE share_links SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`

	sqlShareConsumeHit = `UPDATE share_links SET hits = hits + 1, last_hit_at = ? WHERE id = ? AND hits < max_hits`
	sqlShareAddBytes   = `UPDATE share_links SET transferred_bytes = transferred_bytes + ?, last_hit_at = ?
		WHERE id = ? AND transferred_bytes + ? <= max_total_bytes`

	sqlShareWindowInsert = `INSERT OR IGNORE INTO share_hit_windows
		(token_hash, ip_hash, ua_hash, window_start, hit_consumed, updated_at) VALUES (?, ?, ?, ?, 0, ?)`
	sqlShareWindowGet = `SELECT hit_consumed FROM share_hit_windows
		WHERE token_hash = ? AND ip_hash = ? AND ua_hash = ? AND window_start = ?`
	sqlShareWindowMark = `UPDATE share_hit_windows SET hit_consumed = 1, updated_at = ?
		WHERE token_hash = ? AND ip_hash = ? AND ua_hash = ? AND window_start = ?`
	sqlShareWindowPrune     = `DELETE FROM share_hit_windows WHERE window_start < ?`
	sqlShareWindowCountByUA = `SELECT COUNT(*) FROM share_hit_windows WHERE ua_hash = ?`

	// ---- DAV virtual tree ----
	sqlDAVFilesInFolder = `SELECT ` + fileColumns + ` FROM files f
		WHERE f.folder_path = ? AND f.is_latest = 1 AND f.deleted_at IS NULL
		ORDER BY f.name LIMIT ?`
	sqlDAVFolders       = `SELECT path FROM folders WHERE deleted_at IS NULL ORDER BY path LIMIT ?`
	sqlDAVFolderPath    = `SELECT path FROM folders WHERE path = ? AND deleted_at IS NULL LIMIT 1`
	sqlDAVSubtreeSample = `SELECT folder_path FROM files
		WHERE is_latest = 1 AND deleted_at IS NULL
		AND (folder_path = ? OR substr(folder_path, 1, length(?) + 1) = ? || '/')
		ORDER BY folder_path LIMIT 1`
	sqlDAVFolderExists      = `SELECT COUNT(*) FROM folders WHERE path = ? AND deleted_at IS NULL`
	sqlDAVFileSubtreeExists = `SELECT COUNT(*) FROM files WHERE is_latest = 1 AND deleted_at IS NULL
		AND (folder_path = ? OR substr(folder_path, 1, length(?) + 1) = ? || '/')`
	sqlDAVFolderSubtreeExists = `SELECT COUNT(*) FROM folders WHERE deleted_at IS NULL
		AND (path = ? OR substr(path, 1, length(?) + 1) = ? || '/')`

	// ---- Console stats inline queries ----
	sqlFilesShareCount       = `SELECT COUNT(*) FROM share_links`
	sqlFilesActiveShareCount = `SELECT COUNT(*) FROM share_links WHERE revoked_at IS NULL
		AND (expires_at IS NULL OR expires_at > ?) AND hits < max_hits`
	sqlFilesOpenUploadCount = `SELECT COUNT(*) FROM uploads WHERE status = 'open'`
)

func scannedInt64(found bool, err error, v *int64) (int64, error) {
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	return *v, nil
}

func (t *DomainTx) int64Query(ctx context.Context, query string, args []any) (int64, error) {
	var v int64
	found, err := t.queryRow(ctx, query, args, &v)
	return scannedInt64(found, err, &v)
}

// ---- blobs ----

// BlobGet scans one blobs row by sha256.
func (t *DomainTx) BlobGet(ctx context.Context, sha string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlBlobGet, []any{sha}, dest...)
}

// BlobInsert inserts a new blobs row.
func (t *DomainTx) BlobInsert(ctx context.Context, sha string, size, now int64) (int64, error) {
	return t.exec(ctx, sqlBlobInsert, sha, size, now)
}

// BlobRefreshRefCount recomputes blobs.ref_count from files.
func (t *DomainTx) BlobRefreshRefCount(ctx context.Context, sha string, now int64) (int64, error) {
	return t.exec(ctx, sqlBlobRefCount, sha, now, sha)
}

// BlobSum returns SUM(blobs.size).
func (t *DomainTx) BlobSum(ctx context.Context) (int64, error) {
	return t.int64Query(ctx, sqlBlobSum, nil)
}

// UploadOpenReservedSum returns SUM(uploads.reserved_bytes) of open uploads.
func (t *DomainTx) UploadOpenReservedSum(ctx context.Context) (int64, error) {
	return t.int64Query(ctx, sqlUploadResSum, nil)
}

// BlobCount returns COUNT(*) of blobs.
func (t *DomainTx) BlobCount(ctx context.Context) (int64, error) {
	return t.int64Query(ctx, sqlBlobCount, nil)
}

// BlobTouch updates blobs.last_accessed_at.
func (t *DomainTx) BlobTouch(ctx context.Context, now int64, sha string) (int64, error) {
	return t.exec(ctx, sqlBlobTouch, now, sha)
}

// ---- folders ----

// FolderEnsure inserts a folders row when absent.
func (t *DomainTx) FolderEnsure(ctx context.Context, path, ownerID string, now int64) (int64, error) {
	return t.exec(ctx, sqlFolderEnsure, path, ownerID, now)
}

// FolderCount returns COUNT(*) of live folders.
func (t *DomainTx) FolderCount(ctx context.Context) (int64, error) {
	return t.int64Query(ctx, sqlFolderCount, nil)
}

// ---- files ----

// FileLatestByName streams the latest active generation at folder/name.
func (t *DomainTx) FileLatestByName(ctx context.Context, folder, name string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlFileLatestByName, []any{folder, name}, fn)
}

// FileGet streams one file generation by id.
func (t *DomainTx) FileGet(ctx context.Context, id string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlFileGet, []any{id}, fn)
}

// FileMaxVersion returns the highest version of a logical file.
func (t *DomainTx) FileMaxVersion(ctx context.Context, logicalID string) (int64, error) {
	return t.int64Query(ctx, sqlFileMaxVersion, []any{logicalID})
}

// FileClearLatest clears is_latest on every generation of logicalID.
func (t *DomainTx) FileClearLatest(ctx context.Context, logicalID string) (int64, error) {
	return t.exec(ctx, sqlFileClearLatest, logicalID)
}

// FileInsert inserts one files generation row.
func (t *DomainTx) FileInsert(ctx context.Context, id, logicalID string, version int, folder, name, sha string, size int64, mimeType string, lineCount any, ownerID string, now int64) (int64, error) {
	return t.exec(ctx, sqlFileInsert, id, logicalID, version, folder, name, sha, size, mimeType, lineCount, ownerID, now, now)
}

// FileVersions streams the generations of a logical file newest first.
func (t *DomainTx) FileVersions(ctx context.Context, logicalID string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlFileVersions, []any{logicalID}, fn)
}

// FileList streams latest files (optionally including deleted) under folder.
func (t *DomainTx) FileList(ctx context.Context, includeDeleted bool, folder string, limit int, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlFileList, []any{boolToInt(includeDeleted), folder, folder, folder, folder, limit}, fn)
}

// FileListAll streams the newest generation of every logical file.
func (t *DomainTx) FileListAll(ctx context.Context, includeDeleted bool, folder string, limit int, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlFileListAll, []any{boolToInt(includeDeleted), folder, folder, folder, folder, limit}, fn)
}

// FileDeleteLogical marks every live generation of logicalID deleted.
func (t *DomainTx) FileDeleteLogical(ctx context.Context, now int64, logicalID string) (int64, error) {
	return t.exec(ctx, sqlFileDeleteLogical, now, logicalID)
}

// FileCounts returns the latest-active and live generation counts.
func (t *DomainTx) FileCounts(ctx context.Context) (latest, versions int64, err error) {
	found, qerr := t.queryRow(ctx, sqlFileCounts, nil, &latest, &versions)
	if qerr != nil {
		return 0, 0, qerr
	}
	if !found {
		return 0, 0, nil
	}
	return latest, versions, nil
}

// FileProbeMeta scans name and mime_type of the latest live file of sha.
func (t *DomainTx) FileProbeMeta(ctx context.Context, sha string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlFileProbeMeta, []any{sha}, dest...)
}

// FileSetName updates files.name directly (used by tests that simulate a
// corrupted stored file name).
func (t *DomainTx) FileSetName(ctx context.Context, id, name string) (int64, error) {
	return t.exec(ctx, sqlFileSetName, name, id)
}

// ---- uploads ----

// UploadInsert inserts one uploads row.
func (t *DomainTx) UploadInsert(ctx context.Context, id, principalID string, declaredSize int64, sha any, reservedBytes, createdAt, updatedAt, expiresAt int64) (int64, error) {
	return t.exec(ctx, sqlUploadInsert, id, principalID, declaredSize, sha, reservedBytes, createdAt, updatedAt, expiresAt)
}

// UploadGet streams one uploads row by id.
func (t *DomainTx) UploadGet(ctx context.Context, id string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlUploadGet, []any{id}, fn)
}

// UploadList streams upload sessions newest first, optionally filtered by
// status.
func (t *DomainTx) UploadList(ctx context.Context, status string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlUploadList, []any{status, status}, fn)
}

// UploadPartInsert inserts one upload_parts row.
func (t *DomainTx) UploadPartInsert(ctx context.Context, uploadID string, partNo int, offset, size int64, sha, tempPath string, receivedAt int64) (int64, error) {
	return t.exec(ctx, sqlUploadPartInsert, uploadID, partNo, offset, size, sha, tempPath, receivedAt)
}

// UploadPartsList streams the parts of one upload in part_no order.
func (t *DomainTx) UploadPartsList(ctx context.Context, uploadID string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlUploadPartsList, []any{uploadID}, fn)
}

// UploadAdvance advances the received_bytes/next_part of an open upload.
func (t *DomainTx) UploadAdvance(ctx context.Context, add, now int64, id string, nextPart int, receivedBytes int64) (int64, error) {
	return t.exec(ctx, sqlUploadAdvance, add, now, id, nextPart, receivedBytes)
}

// UploadComplete marks an open upload completed with its digest and size.
func (t *DomainTx) UploadComplete(ctx context.Context, sha string, received, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlUploadComplete, sha, received, now, id)
}

// UploadAbort marks an open upload aborted.
func (t *DomainTx) UploadAbort(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlUploadAbort, now, id)
}

// UploadExpire marks an open upload expired.
func (t *DomainTx) UploadExpire(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlUploadExpire, now, id)
}

// UploadPartsDelete removes every upload_parts row of uploadID.
func (t *DomainTx) UploadPartsDelete(ctx context.Context, uploadID string) (int64, error) {
	return t.exec(ctx, sqlUploadPartsDel, uploadID)
}

// UploadExpireDue marks every open upload past its expiry as expired.
func (t *DomainTx) UploadExpireDue(ctx context.Context, now int64) (int64, error) {
	return t.exec(ctx, sqlUploadExpireDue, now, now)
}

// UploadExpiredIDs streams the ids of uploads marked expired at now.
func (t *DomainTx) UploadExpiredIDs(ctx context.Context, now int64, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlUploadExpiredIDs, []any{now}, fn)
}

// ---- share links ----

// ShareInsert inserts one share_links row.
func (t *DomainTx) ShareInsert(ctx context.Context, id, tokenHash, fileID string, maxHits int, maxTotal int64, expires any, createdBy string, now int64) (int64, error) {
	return t.exec(ctx, sqlShareInsert, id, tokenHash, fileID, maxHits, maxTotal, expires, createdBy, now)
}

// ShareGet streams one share_links row by id.
func (t *DomainTx) ShareGet(ctx context.Context, id string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlShareGet, []any{id}, fn)
}

// ShareByTokenHash streams the share link matching a token hash.
func (t *DomainTx) ShareByTokenHash(ctx context.Context, tokenHash string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlShareByTokenHash, []any{tokenHash}, fn)
}

// ShareList streams every share link newest first.
func (t *DomainTx) ShareList(ctx context.Context, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlShareList, nil, fn)
}

// ShareRevoke sets share_links.revoked_at.
func (t *DomainTx) ShareRevoke(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlShareRevoke, now, id)
}

// ShareConsumeHit increments share_links.hits while hits < max_hits.
func (t *DomainTx) ShareConsumeHit(ctx context.Context, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlShareConsumeHit, now, id)
}

// ShareAddBytes adds transferred bytes while within max_total_bytes.
func (t *DomainTx) ShareAddBytes(ctx context.Context, segLen, now int64, id string) (int64, error) {
	return t.exec(ctx, sqlShareAddBytes, segLen, now, id, segLen)
}

// ShareWindowInsert inserts a share_hit_windows row when absent.
func (t *DomainTx) ShareWindowInsert(ctx context.Context, tokenHash, ipHash, uaHash string, windowStart, now int64) (int64, error) {
	return t.exec(ctx, sqlShareWindowInsert, tokenHash, ipHash, uaHash, windowStart, now)
}

// ShareWindowGet scans hit_consumed of one hit window.
func (t *DomainTx) ShareWindowGet(ctx context.Context, tokenHash, ipHash, uaHash string, windowStart int64, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlShareWindowGet, []any{tokenHash, ipHash, uaHash, windowStart}, dest...)
}

// ShareWindowMark marks a hit window consumed.
func (t *DomainTx) ShareWindowMark(ctx context.Context, now int64, tokenHash, ipHash, uaHash string, windowStart int64) (int64, error) {
	return t.exec(ctx, sqlShareWindowMark, now, tokenHash, ipHash, uaHash, windowStart)
}

// ShareWindowPrune deletes share_hit_windows rows older than cutoff.
func (t *DomainTx) ShareWindowPrune(ctx context.Context, cutoff int64) (int64, error) {
	return t.exec(ctx, sqlShareWindowPrune, cutoff)
}

// ShareLinksCount returns COUNT(*) of share_links.
func (t *DomainTx) ShareLinksCount(ctx context.Context) (int64, error) {
	return t.int64Query(ctx, sqlFilesShareCount, nil)
}

// ActiveShareLinksCount returns COUNT(*) of active share links at now.
func (t *DomainTx) ActiveShareLinksCount(ctx context.Context, now int64) (int64, error) {
	return t.int64Query(ctx, sqlFilesActiveShareCount, []any{now})
}

// OpenUploadsCount returns COUNT(*) of open uploads.
func (t *DomainTx) OpenUploadsCount(ctx context.Context) (int64, error) {
	return t.int64Query(ctx, sqlFilesOpenUploadCount, nil)
}

// ---- DAV virtual tree ----

// DAVFilesInFolder streams the latest active files directly in folder.
func (t *DomainTx) DAVFilesInFolder(ctx context.Context, folder string, limit int, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlDAVFilesInFolder, []any{folder, limit}, fn)
}

// DAVFolders streams live folder paths in path order.
func (t *DomainTx) DAVFolders(ctx context.Context, limit int, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlDAVFolders, []any{limit}, fn)
}

// DAVFolderPath scans the stored path of one live folder.
func (t *DomainTx) DAVFolderPath(ctx context.Context, vpath string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlDAVFolderPath, []any{vpath}, dest...)
}

// DAVSubtreeSample scans a descendant folder_path sample below vpath.
func (t *DomainTx) DAVSubtreeSample(ctx context.Context, vpath string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlDAVSubtreeSample, []any{vpath, vpath, vpath}, dest...)
}

// DAVFolderExists returns COUNT(*) of live folders at vpath.
func (t *DomainTx) DAVFolderExists(ctx context.Context, vpath string) (int64, error) {
	return t.int64Query(ctx, sqlDAVFolderExists, []any{vpath})
}

// DAVFileSubtreeExists returns COUNT(*) of live files below vpath.
func (t *DomainTx) DAVFileSubtreeExists(ctx context.Context, vpath string) (int64, error) {
	return t.int64Query(ctx, sqlDAVFileSubtreeExists, []any{vpath, vpath, vpath})
}

// DAVFolderSubtreeExists returns COUNT(*) of live folders below vpath.
func (t *DomainTx) DAVFolderSubtreeExists(ctx context.Context, vpath string) (int64, error) {
	return t.int64Query(ctx, sqlDAVFolderSubtreeExists, []any{vpath, vpath, vpath})
}

// ---- read-only verification (DomainRead) ----

// UploadPartsCount returns COUNT(*) of upload_parts rows of uploadID.
func (r *DomainRead) UploadPartsCount(ctx context.Context, uploadID string) (int64, error) {
	var v int64
	found, err := r.queryRow(ctx, sqlUploadPartsCount, []any{uploadID}, &v)
	return scannedInt64(found, err, &v)
}

// ShareWindowCountByUA returns COUNT(*) of share_hit_windows rows with the
// given ua_hash.
func (r *DomainRead) ShareWindowCountByUA(ctx context.Context, uaHash string) (int64, error) {
	var v int64
	found, err := r.queryRow(ctx, sqlShareWindowCountByUA, []any{uaHash}, &v)
	return scannedInt64(found, err, &v)
}
