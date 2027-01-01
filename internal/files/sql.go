package files

import (
	"context"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Files-domain persistence helpers. All SQL text and statement execution live
// in internal/store (files_repo.go); these helpers only map rows to the domain
// structs. database/sql is imported only by internal/store.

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

func txFileLatestByName(ctx context.Context, tx *store.DomainTx, folder, name string) (File, bool, error) {
	var f File
	found := false
	err := tx.FileLatestByName(ctx, folder, name, func(scan func(dest ...any) error) error {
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

func txFileByID(ctx context.Context, tx *store.DomainTx, id string) (File, bool, error) {
	var f File
	found := false
	err := tx.FileGet(ctx, id, func(scan func(dest ...any) error) error {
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

func txFileVersions(ctx context.Context, tx *store.DomainTx, logicalID string) ([]File, error) {
	var out []File
	err := tx.FileVersions(ctx, logicalID, func(scan func(dest ...any) error) error {
		f, serr := scanFile(scan)
		if serr != nil {
			return serr
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

func txFileList(ctx context.Context, tx *store.DomainTx, includeDeleted bool, folder string, limit int) ([]File, error) {
	var out []File
	err := tx.FileList(ctx, includeDeleted, folder, limit, func(scan func(dest ...any) error) error {
		f, serr := scanFile(scan)
		if serr != nil {
			return serr
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

func txFileListAll(ctx context.Context, tx *store.DomainTx, includeDeleted bool, folder string, limit int) ([]File, error) {
	var out []File
	err := tx.FileListAll(ctx, includeDeleted, folder, limit, func(scan func(dest ...any) error) error {
		f, serr := scanFile(scan)
		if serr != nil {
			return serr
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

func txDAVFiles(ctx context.Context, tx *store.DomainTx, folder string, limit int) ([]File, error) {
	var out []File
	err := tx.DAVFilesInFolder(ctx, folder, limit, func(scan func(dest ...any) error) error {
		f, serr := scanFile(scan)
		if serr != nil {
			return serr
		}
		out = append(out, f)
		return nil
	})
	return out, err
}

func txBlobGet(ctx context.Context, tx *store.DomainTx, sha string) (Blob, bool, error) {
	var b Blob
	var last int64
	found, err := tx.BlobGet(ctx, sha, &b.SHA256, &b.Size, &b.RefCount, &b.CreatedAt, &last)
	if err != nil || !found {
		return Blob{}, false, err
	}
	if last > 0 {
		v := last
		b.LastAccessedAt = &v
	}
	return b, true, nil
}

// usageBytesTx returns SUM(blobs.size) + SUM(open uploads.reserved_bytes).
func usageBytesTx(ctx context.Context, tx *store.DomainTx) (blobBytes, reservedBytes int64, err error) {
	blobBytes, err = tx.BlobSum(ctx)
	if err != nil {
		return 0, 0, err
	}
	reservedBytes, err = tx.UploadOpenReservedSum(ctx)
	if err != nil {
		return 0, 0, err
	}
	return blobBytes, reservedBytes, nil
}

// ensureFoldersTx inserts every ancestor folder of folder for ownerID.
func ensureFoldersTx(ctx context.Context, tx *store.DomainTx, folder, ownerID string, now int64) error {
	for _, f := range folderChain(folder) {
		if _, err := tx.FolderEnsure(ctx, f, ownerID, now); err != nil {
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
	if _, err := tx.BlobInsert(ctx, sha, size, now); err != nil {
		return Blob{}, internalErr("files: insert blob failed")
	}
	return Blob{SHA256: sha, Size: size, RefCount: 0, CreatedAt: now}, nil
}

func refreshRefCountTx(ctx context.Context, tx *store.DomainTx, sha string, now int64) error {
	_, err := tx.BlobRefreshRefCount(ctx, sha, now)
	return err
}
