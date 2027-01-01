package files

import (
	"context"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Files-domain SQL. Statements are constants with bound parameters only — no
// request value is ever concatenated into SQL text. database/sql is imported
// only by internal/store; this package runs its statements through
// store.DomainTx.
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
)

func nullZeroInt(v int) any {
	if v == 0 {
		return nil
	}
	return v
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func scanFile(scan func(dest ...any) error) (File, error) {
	var f File
	var latest int
	var lineCount, deletedAt int64
	err := scan(&f.ID, &f.LogicalID, &f.Version, &latest, &f.FolderPath, &f.Name,
		&f.BlobSHA256, &f.Size, &f.MimeType, &lineCount, &f.OwnerID,
		&f.CreatedAt, &f.UpdatedAt, &deletedAt)
	if err != nil {
		return File{}, err
	}
	f.IsLatest = latest != 0
	if lineCount > 0 && lineCount <= 1<<30 {
		v := int(lineCount)
		f.LineCount = &v
	}
	if deletedAt > 0 {
		v := deletedAt
		f.DeletedAt = &v
	}
	if f.FolderPath == "/" {
		f.Path = "/" + f.Name
	} else {
		f.Path = f.FolderPath + "/" + f.Name
	}
	return f, nil
}

func txFiles(ctx context.Context, tx *store.DomainTx, query string, args []any) ([]File, error) {
	var out []File
	err := tx.Query(ctx, query, args, func(scan func(dest ...any) error) error {
		f, serr := scanFile(scan)
		if serr != nil {
			return serr
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

func txFileOne(ctx context.Context, tx *store.DomainTx, query string, args []any) (File, bool, error) {
	var f File
	found := false
	err := tx.Query(ctx, query, args, func(scan func(dest ...any) error) error {
		ff, serr := scanFile(scan)
		if serr != nil {
			return serr
		}
		f = ff
		found = true
		return nil
	})
	if err != nil {
		return File{}, false, err
	}
	return f, found, nil
}

func txBlobGet(ctx context.Context, tx *store.DomainTx, sha string) (Blob, bool, error) {
	var b Blob
	var last int64
	found, err := tx.QueryRow(ctx, sqlBlobGet, []any{sha}, &b.SHA256, &b.Size, &b.RefCount, &b.CreatedAt, &last)
	if err != nil || !found {
		return Blob{}, false, err
	}
	if last > 0 {
		v := last
		b.LastAccessedAt = &v
	}
	return b, true, nil
}

func txInt64(ctx context.Context, tx *store.DomainTx, query string, args []any) (int64, error) {
	var v int64
	_, err := tx.QueryRow(ctx, query, args, &v)
	return v, err
}

// usageBytesTx returns SUM(blobs.size) + SUM(open uploads.reserved_bytes).
func usageBytesTx(ctx context.Context, tx *store.DomainTx) (blobBytes, reservedBytes int64, err error) {
	blobBytes, err = txInt64(ctx, tx, sqlBlobSum, nil)
	if err != nil {
		return 0, 0, err
	}
	reservedBytes, err = txInt64(ctx, tx, sqlUploadResSum, nil)
	if err != nil {
		return 0, 0, err
	}
	return blobBytes, reservedBytes, nil
}

// ensureFoldersTx inserts every ancestor folder of folder for ownerID.
func ensureFoldersTx(ctx context.Context, tx *store.DomainTx, folder, ownerID string, now int64) error {
	for _, f := range folderChain(folder) {
		if _, err := tx.Exec(ctx, sqlFolderEnsure, f, ownerID, now); err != nil {
			return err
		}
	}
	return nil
}

// insertBlobTx checks the storage quota and inserts the blob row when new.
// It returns the resulting blob (existing or new). A new blob that would push
// usage over storageMaxBytes fails with SV_FIL501 (507 FIL501).
func insertBlobTx(ctx context.Context, tx *store.DomainTx, sha string, size int64, now int64, storageMax int64) (Blob, *errors.Error) {
	existing, found, err := txBlobGet(ctx, tx, sha)
	if err != nil {
		return Blob{}, internalErr("files: blob lookup failed")
	}
	if found {
		return existing, nil
	}
	blobBytes, reserved, err := usageBytesTx(ctx, tx)
	if err != nil {
		return Blob{}, internalErr("files: quota lookup failed")
	}
	if size < 0 || blobBytes+reserved+size > storageMax || blobBytes+reserved+size < 0 {
		return Blob{}, errCode("SV_FIL501", "storage_max_bytes capacity exceeded")
	}
	if _, err := tx.Exec(ctx, sqlBlobInsert, sha, size, now); err != nil {
		return Blob{}, internalErr("files: insert blob failed")
	}
	return Blob{SHA256: sha, Size: size, RefCount: 0, CreatedAt: now}, nil
}

func refreshRefCountTx(ctx context.Context, tx *store.DomainTx, sha string, now int64) error {
	_, err := tx.Exec(ctx, sqlBlobRefCount, sha, now, sha)
	return err
}
