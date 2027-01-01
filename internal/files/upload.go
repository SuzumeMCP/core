package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Upload SQL.
const (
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
)

// Upload is one uploads row.
type Upload struct {
	ID            string
	PrincipalID   string
	DeclaredSize  int64
	SHA256        string
	ReceivedBytes int64
	NextPart      int
	Status        string
	ReservedBytes int64
	CreatedAt     int64
	UpdatedAt     int64
	ExpiresAt     int64
}

// UploadView is the API/Console view of an upload session.
type UploadView struct {
	ID            string `json:"id"`
	PrincipalID   string `json:"principal_id"`
	DeclaredSize  int64  `json:"declared_size"`
	SHA256        string `json:"sha256,omitempty"`
	ReceivedBytes int64  `json:"received_bytes"`
	NextPart      int    `json:"next_part"`
	Status        string `json:"status"`
	ReservedBytes int64  `json:"reserved_bytes"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

// UploadCreateInput is the POST /api/v0/uploads body.
type UploadCreateInput struct {
	PrincipalID  string `json:"-"`
	DeclaredSize int64  `json:"declared_size"`
	SHA256       string `json:"sha256,omitempty"`
}

// UploadPartInput is one PUT /api/v0/uploads/{id}/parts/{n} request.
type UploadPartInput struct {
	UploadID      string
	PartNo        int
	Offset        *int64
	ContentLength int64
	Body          io.Reader
}

// UploadCompleteResult is the POST /api/v0/uploads/{id}/complete response.
type UploadCompleteResult struct {
	UploadID string `json:"upload_id"`
	Status   string `json:"status"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	BlobSH   string `json:"blob_sha256"`
	FileID   string `json:"-"`
}

// UploadPart is one upload_parts row.
type UploadPart struct {
	PartNo     int
	Offset     int64
	Size       int64
	SHA256     string
	TempPath   string
	ReceivedAt int64
}

func scanUpload(scan func(dest ...any) error) (Upload, error) {
	var u Upload
	err := scan(&u.ID, &u.PrincipalID, &u.DeclaredSize, &u.SHA256, &u.ReceivedBytes, &u.NextPart,
		&u.Status, &u.ReservedBytes, &u.CreatedAt, &u.UpdatedAt, &u.ExpiresAt)
	if err != nil {
		return Upload{}, err
	}
	return u, nil
}

func txUploadOne(ctx context.Context, tx *store.DomainTx, query string, args []any) (Upload, bool, error) {
	var u Upload
	found := false
	err := tx.Query(ctx, query, args, func(scan func(dest ...any) error) error {
		v, serr := scanUpload(scan)
		if serr != nil {
			return serr
		}
		u = v
		found = true
		return nil
	})
	if err != nil {
		return Upload{}, false, err
	}
	return u, found, nil
}

func uploadView(u Upload) UploadView {
	return UploadView{
		ID: u.ID, PrincipalID: u.PrincipalID, DeclaredSize: u.DeclaredSize, SHA256: u.SHA256,
		ReceivedBytes: u.ReceivedBytes, NextPart: u.NextPart, Status: u.Status,
		ReservedBytes: u.ReservedBytes, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, ExpiresAt: u.ExpiresAt,
	}
}

func (s *Service) uploadRoot() (*os.Root, error) {
	if err := os.MkdirAll(s.uplDir, 0o750); err != nil {
		return nil, err
	}
	return os.OpenRoot(s.uplDir)
}

// cleanupUploadDir removes every temporary part file of an upload.
func (s *Service) cleanupUploadDir(uploadID string) {
	if !validUploadID(uploadID) {
		return
	}
	root, err := s.uploadRoot()
	if err != nil {
		return
	}
	_ = root.RemoveAll(uploadID)
	_ = root.Close()
}

func validUploadID(id string) bool {
	if !strings.HasPrefix(id, "upl_") || len(id) > 64 || len(id) < 30 {
		return false
	}
	for i := 4; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}
		return false
	}
	return true
}

// CreateUpload opens a multipart upload session and reserves declared_size
// bytes against the storage quota (507 SV_FIL501 when it would exceed
// storage_max_bytes).
func (s *Service) CreateUpload(ctx context.Context, in UploadCreateInput) (UploadView, *errors.Error) {
	if in.DeclaredSize <= 0 || in.DeclaredSize > MaxDeclaredUploadBytes {
		return UploadView{}, errCode("SV_REQ102", "declared_size is out of range")
	}
	sha := strings.ToLower(strings.TrimSpace(in.SHA256))
	if sha != "" && !validSHA256Hex(sha) {
		return UploadView{}, errCode("SV_REQ102", "sha256 must be 64 lowercase hex characters")
	}
	id, gerr := s.gen.New(platform.PrefixUpload)
	if gerr != nil {
		return UploadView{}, internalErr("files: generate upload id failed")
	}
	sett := s.settings(ctx)
	now := s.nowUnix()
	expires := now + s.uplTTL
	var out UploadView
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		blobBytes, reserved, err := usageBytesTx(ctx, tx)
		if err != nil {
			return internalErr("files: quota lookup failed")
		}
		if in.DeclaredSize > sett.StorageMaxBytes || blobBytes+reserved+in.DeclaredSize > sett.StorageMaxBytes ||
			blobBytes+reserved+in.DeclaredSize < 0 {
			return errCode("SV_FIL501", "storage_max_bytes capacity exceeded")
		}
		var shaArg any
		if sha != "" {
			shaArg = sha
		}
		if _, err := tx.Exec(ctx, sqlUploadInsert, id, in.PrincipalID, in.DeclaredSize, shaArg,
			in.DeclaredSize, now, now, expires); err != nil {
			return internalErr("files: insert upload failed")
		}
		out = uploadView(Upload{
			ID: id, PrincipalID: in.PrincipalID, DeclaredSize: in.DeclaredSize, SHA256: sha,
			NextPart: 1, Status: "open", ReservedBytes: in.DeclaredSize,
			CreatedAt: now, UpdatedAt: now, ExpiresAt: expires,
		})
		return nil
	})
	if txe != nil {
		return UploadView{}, txe
	}
	return out, nil
}

// GetUpload returns one upload session.
func (s *Service) GetUpload(ctx context.Context, id string) (UploadView, *errors.Error) {
	if !validUploadID(id) {
		return UploadView{}, errCode("AP_UPL301", "upload session does not exist")
	}
	var out UploadView
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		u, found, err := txUploadOne(ctx, tx, sqlUploadGet, []any{id})
		if err != nil {
			return internalErr("files: upload lookup failed")
		}
		if !found {
			return errCode("AP_UPL301", "upload session does not exist")
		}
		out = uploadView(u)
		return nil
	})
	if txe != nil {
		return UploadView{}, txe
	}
	return out, nil
}

// ListUploads lists upload sessions newest first, optionally filtered by
// status (open|completed|aborted|expired).
func (s *Service) ListUploads(ctx context.Context, status string) ([]UploadView, *errors.Error) {
	switch status {
	case "", "open", "completed", "aborted", "expired":
	default:
		return nil, errCode("SV_REQ102", "status filter must be open, completed, aborted or expired")
	}
	out := []UploadView{}
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		return tx.Query(ctx, sqlUploadList, []any{status, status}, func(scan func(dest ...any) error) error {
			u, err := scanUpload(scan)
			if err != nil {
				return err
			}
			out = append(out, uploadView(u))
			return nil
		})
	})
	if txe != nil {
		return nil, txe
	}
	return out, nil
}

// expireOrRejectTx marks an open upload past its expiry as expired and
// removes its parts rows. The caller cleans the temp directory afterwards.
func expireIfDueTx(ctx context.Context, tx *store.DomainTx, u Upload, now int64) (bool, error) {
	if u.Status == "open" && u.ExpiresAt <= now {
		if _, err := tx.Exec(ctx, sqlUploadExpire, now, u.ID); err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, sqlUploadPartsDel, u.ID); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// PutUploadPart stores one part of a multipart upload. Parts must arrive in
// order (next_part) and at the exact offset (received_bytes); a mismatch or
// size inconsistency is AP_UPL101. The body is streamed to disk outside any
// transaction and hashed while writing.
func (s *Service) PutUploadPart(ctx context.Context, in UploadPartInput) (UploadView, *errors.Error) {
	if !validUploadID(in.UploadID) {
		return UploadView{}, errCode("AP_UPL301", "upload session does not exist")
	}
	if in.PartNo < 1 || in.PartNo > MaxUploadParts {
		return UploadView{}, errCode("SV_REQ102", "part number is out of range")
	}
	if in.Body == nil {
		return UploadView{}, errCode("AP_UPL101", "request body is required")
	}
	now := s.nowUnix()
	chunkLimit := s.uploadChunkLimit()
	// Step 1: read the session snapshot in a short tx.
	var snap Upload
	expired := false
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		u, found, err := txUploadOne(ctx, tx, sqlUploadGet, []any{in.UploadID})
		if err != nil {
			return internalErr("files: upload lookup failed")
		}
		if !found {
			return errCode("AP_UPL301", "upload session does not exist")
		}
		if wasExpired, e := expireIfDueTx(ctx, tx, u, now); e != nil {
			return internalErr("files: expire upload failed")
		} else if wasExpired || u.Status == "expired" {
			expired = true
			return nil
		}
		if u.Status != "open" {
			return errCode("AP_UPL301", "upload session is not open")
		}
		if in.PartNo != u.NextPart {
			return errCode("AP_UPL101", "part is out of order")
		}
		if in.Offset != nil && *in.Offset != u.ReceivedBytes {
			return errCode("AP_UPL101", "part offset does not match received_bytes")
		}
		if in.ContentLength >= 0 && in.ContentLength > chunkLimit {
			return errCode("SV_REQ501", "part body exceeds the chunk limit")
		}
		remaining := u.DeclaredSize - u.ReceivedBytes
		if remaining <= 0 || (in.ContentLength >= 0 && in.ContentLength > remaining) {
			return errCode("AP_UPL101", "part exceeds declared_size")
		}
		snap = u
		return nil
	})
	if txe != nil {
		return UploadView{}, txe
	}
	if expired {
		s.cleanupUploadDir(in.UploadID)
		return UploadView{}, errCode("AP_UPL302", "upload session expired")
	}
	remaining := snap.DeclaredSize - snap.ReceivedBytes
	limit := chunkLimit
	if remaining < limit {
		limit = remaining
	}
	// Step 2: stream the body to a temp file outside the transaction.
	root, rerr := s.uploadRoot()
	if rerr != nil {
		return UploadView{}, internalErr("files: open upload storage failed")
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(in.UploadID, 0o750); err != nil {
		return UploadView{}, internalErr("files: create upload directory failed")
	}
	randSuffix, rlerr := randHex(6)
	if rlerr != nil {
		return UploadView{}, internalErr("files: prepare part temp name failed")
	}
	partRel := in.UploadID + "/part-" + strconv.Itoa(in.PartNo)
	tmpRel := in.UploadID + "/" + randSuffix + ".tmp"
	f, ferr := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if ferr != nil {
		return UploadView{}, internalErr("files: create part temp file failed")
	}
	cleanupTmp := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	h := sha256.New()
	limitReader := io.LimitReader(in.Body, limit+1)
	n, cpErr := io.Copy(io.MultiWriter(f, h), limitReader)
	if cpErr != nil {
		cleanupTmp()
		return UploadView{}, errCode("AP_UPL101", "part body could not be read")
	}
	if n > limit {
		cleanupTmp()
		if limit < chunkLimit {
			return UploadView{}, errCode("AP_UPL101", "part exceeds declared_size")
		}
		return UploadView{}, errCode("SV_REQ501", "part body exceeds the chunk limit")
	}
	if in.ContentLength >= 0 && n != in.ContentLength {
		cleanupTmp()
		return UploadView{}, errCode("AP_UPL101", "part size does not match Content-Length")
	}
	if err := f.Sync(); err != nil {
		cleanupTmp()
		return UploadView{}, internalErr("files: sync part file failed")
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return UploadView{}, internalErr("files: close part file failed")
	}
	_ = root.Remove(partRel)
	if err := root.Rename(tmpRel, partRel); err != nil {
		_ = root.Remove(tmpRel)
		return UploadView{}, internalErr("files: install part file failed")
	}
	partSHA := hex.EncodeToString(h.Sum(nil))
	partSize := n
	// Step 3: commit the part row and advance the session atomically.
	var out UploadView
	commitNow := s.nowUnix()
	txe = s.withTx(ctx, func(tx *store.DomainTx) error {
		u, found, err := txUploadOne(ctx, tx, sqlUploadGet, []any{in.UploadID})
		if err != nil {
			return internalErr("files: upload lookup failed")
		}
		if !found {
			return errCode("AP_UPL301", "upload session does not exist")
		}
		if wasExpired, e := expireIfDueTx(ctx, tx, u, commitNow); e != nil {
			return internalErr("files: expire upload failed")
		} else if wasExpired || u.Status == "expired" {
			expired = true
			return errCode("AP_UPL302", "upload session expired")
		}
		if u.Status != "open" {
			return errCode("AP_UPL301", "upload session is not open")
		}
		n, aerr := tx.Exec(ctx, sqlUploadAdvance, partSize, commitNow, u.ID, u.NextPart, u.ReceivedBytes)
		if aerr != nil {
			return internalErr("files: advance upload failed")
		}
		if n == 0 {
			return errCode("AP_UPL101", "part order changed concurrently")
		}
		if _, perr := tx.Exec(ctx, sqlUploadPartInsert, u.ID, in.PartNo, u.ReceivedBytes, partSize,
			partSHA, partRel, commitNow); perr != nil {
			return internalErr("files: insert upload part failed")
		}
		out = uploadView(Upload{
			ID: u.ID, PrincipalID: u.PrincipalID, DeclaredSize: u.DeclaredSize, SHA256: u.SHA256,
			ReceivedBytes: u.ReceivedBytes + partSize, NextPart: u.NextPart + 1, Status: "open",
			ReservedBytes: u.ReservedBytes, CreatedAt: u.CreatedAt, UpdatedAt: commitNow, ExpiresAt: u.ExpiresAt,
		})
		return nil
	})
	if txe != nil {
		_ = root.Remove(partRel)
		if expired {
			s.cleanupUploadDir(in.UploadID)
		}
		return UploadView{}, txe
	}
	return out, nil
}

// CompleteUpload verifies the assembled SHA-256 against the declared digest
// (AP_UPL401 on mismatch), concatenates the parts into the CAS and releases
// the reservation. All byte work happens outside any transaction.
func (s *Service) CompleteUpload(ctx context.Context, uploadID string) (UploadCompleteResult, *errors.Error) {
	if !validUploadID(uploadID) {
		return UploadCompleteResult{}, errCode("AP_UPL301", "upload session does not exist")
	}
	now := s.nowUnix()
	var snap Upload
	var parts []UploadPart
	alreadyCompleted := false
	var expired bool
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		u, found, err := txUploadOne(ctx, tx, sqlUploadGet, []any{uploadID})
		if err != nil {
			return internalErr("files: upload lookup failed")
		}
		if !found {
			return errCode("AP_UPL301", "upload session does not exist")
		}
		if wasExpired, e := expireIfDueTx(ctx, tx, u, now); e != nil {
			return internalErr("files: expire upload failed")
		} else if wasExpired || u.Status == "expired" {
			expired = true
			return nil
		}
		if u.Status == "completed" {
			alreadyCompleted = true
			snap = u
			return nil
		}
		if u.Status != "open" {
			return errCode("AP_UPL301", "upload session is not open")
		}
		if u.ReceivedBytes != u.DeclaredSize {
			return errCode("AP_UPL101", "upload is incomplete")
		}
		if err := tx.Query(ctx, sqlUploadPartsList, []any{uploadID}, func(scan func(dest ...any) error) error {
			var p UploadPart
			if serr := scan(&p.PartNo, &p.Offset, &p.Size, &p.SHA256, &p.TempPath); serr != nil {
				return serr
			}
			parts = append(parts, p)
			return nil
		}); err != nil {
			return internalErr("files: list upload parts failed")
		}
		var off int64
		for i, p := range parts {
			if p.PartNo != i+1 || p.Offset != off || p.Size < 0 {
				return errCode("AP_UPL101", "upload parts are not contiguous")
			}
			off += p.Size
		}
		if off != u.DeclaredSize || len(parts) != u.NextPart-1 {
			return errCode("AP_UPL101", "upload parts do not cover declared_size")
		}
		snap = u
		return nil
	})
	if txe != nil {
		return UploadCompleteResult{}, txe
	}
	if expired {
		s.cleanupUploadDir(uploadID)
		return UploadCompleteResult{}, errCode("AP_UPL302", "upload session expired")
	}
	if alreadyCompleted {
		return UploadCompleteResult{
			UploadID: snap.ID, Status: "completed", SHA256: snap.SHA256,
			Size: snap.ReceivedBytes, BlobSH: snap.SHA256,
		}, nil
	}
	if len(parts) == 0 && snap.DeclaredSize > 0 {
		return UploadCompleteResult{}, errCode("AP_UPL101", "upload has no parts")
	}
	// Concatenate the parts into a temp CAS blob outside any transaction.
	uRoot, urerr := s.uploadRoot()
	if urerr != nil {
		return UploadCompleteResult{}, internalErr("files: open upload storage failed")
	}
	defer func() { _ = uRoot.Close() }()
	bRoot, tf, tmpRel, _, te := s.createTempBlob()
	if te != nil {
		return UploadCompleteResult{}, te
	}
	defer func() { _ = bRoot.Close() }()
	h := sha256.New()
	cw := &countWriter{}
	sniff := &mimeSniffer{validUTF8: true}
	for _, p := range parts {
		rel := p.TempPath
		if !strings.HasPrefix(rel, uploadID+"/part-") {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return UploadCompleteResult{}, errCode("AP_UPL101", "upload part path is invalid")
		}
		pf, oerr := uRoot.Open(rel)
		if oerr != nil {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return UploadCompleteResult{}, internalErr("files: upload part file is missing")
		}
		_, cpErr := io.Copy(io.MultiWriter(tf, h, cw, sniff), pf)
		_ = pf.Close()
		if cpErr != nil {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return UploadCompleteResult{}, internalErr("files: concatenate upload parts failed")
		}
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		_ = bRoot.Remove(tmpRel)
		return UploadCompleteResult{}, internalErr("files: sync assembled upload failed")
	}
	if err := tf.Close(); err != nil {
		_ = bRoot.Remove(tmpRel)
		return UploadCompleteResult{}, internalErr("files: close assembled upload failed")
	}
	if cw.n != snap.DeclaredSize {
		_ = bRoot.Remove(tmpRel)
		return UploadCompleteResult{}, errCode("AP_UPL401", "assembled size does not match declared_size")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if snap.SHA256 != "" && !strings.EqualFold(snap.SHA256, sum) {
		_ = bRoot.Remove(tmpRel)
		// Failed uploads are aborted and their temp files removed.
		_ = s.withTx(ctx, func(tx *store.DomainTx) error {
			_, _ = tx.Exec(ctx, sqlUploadAbort, s.nowUnix(), uploadID)
			_, _ = tx.Exec(ctx, sqlUploadPartsDel, uploadID)
			return nil
		})
		s.cleanupUploadDir(uploadID)
		return UploadCompleteResult{}, errCode("AP_UPL401", "SHA-256 checksum mismatch")
	}
	// Commit: release the reservation (status completed) before the quota
	// check so the upload's own reserved_bytes are not double counted.
	sett := s.settings(ctx)
	if !MimeAllowed(sett.AllowedMime, sniff.mimeType()) {
		// The assembled bytes violate settings.allowed_mime: refuse the
		// completion (SV_FIL104) and abort the upload like a checksum mismatch.
		_ = bRoot.Remove(tmpRel)
		_ = s.withTx(ctx, func(tx *store.DomainTx) error {
			_, _ = tx.Exec(ctx, sqlUploadAbort, s.nowUnix(), uploadID)
			_, _ = tx.Exec(ctx, sqlUploadPartsDel, uploadID)
			return nil
		})
		s.cleanupUploadDir(uploadID)
		return UploadCompleteResult{}, errCode("SV_FIL104", "MIME type is not allowed by settings.allowed_mime")
	}
	commitNow := s.nowUnix()
	txe = s.withTx(ctx, func(tx *store.DomainTx) error {
		u, found, err := txUploadOne(ctx, tx, sqlUploadGet, []any{uploadID})
		if err != nil || !found {
			return errCode("AP_UPL301", "upload session does not exist")
		}
		if u.Status != "open" {
			return errCode("AP_UPL301", "upload session is not open")
		}
		n, cerr := tx.Exec(ctx, sqlUploadComplete, sum, cw.n, commitNow, uploadID)
		if cerr != nil {
			return internalErr("files: complete upload failed")
		}
		if n == 0 {
			return errCode("AP_UPL301", "upload session is not open")
		}
		if _, derr := tx.Exec(ctx, sqlUploadPartsDel, uploadID); derr != nil {
			return internalErr("files: clear upload parts failed")
		}
		if _, e := insertBlobTx(ctx, tx, sum, cw.n, commitNow, sett.StorageMaxBytes); e != nil {
			return e
		}
		if err := installTempBlob(bRoot, tmpRel, sum); err != nil {
			return internalErr("files: install upload blob failed")
		}
		return nil
	})
	if txe != nil {
		_ = bRoot.Remove(tmpRel)
		return UploadCompleteResult{}, txe
	}
	s.cleanupUploadDir(uploadID)
	return UploadCompleteResult{
		UploadID: uploadID, Status: "completed", SHA256: sum, Size: cw.n, BlobSH: sum,
	}, nil
}

// AbortUpload cancels an open upload: its reservation is released (status
// aborted) and every temp file is deleted. Aborting an already aborted upload
// is idempotent; aborting a completed one is SV_REQ402.
func (s *Service) AbortUpload(ctx context.Context, uploadID string) (UploadView, *errors.Error) {
	if !validUploadID(uploadID) {
		return UploadView{}, errCode("AP_UPL301", "upload session does not exist")
	}
	now := s.nowUnix()
	var out UploadView
	cleanup := false
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		u, found, err := txUploadOne(ctx, tx, sqlUploadGet, []any{uploadID})
		if err != nil {
			return internalErr("files: upload lookup failed")
		}
		if !found {
			return errCode("AP_UPL301", "upload session does not exist")
		}
		if wasExpired, e := expireIfDueTx(ctx, tx, u, now); e != nil {
			return internalErr("files: expire upload failed")
		} else if wasExpired || u.Status == "expired" {
			cleanup = true
			return errCode("AP_UPL302", "upload session expired")
		}
		switch u.Status {
		case "aborted":
			out = uploadView(u)
			return nil
		case "completed":
			return errCode("SV_REQ402", "upload session is already completed")
		}
		if _, err := tx.Exec(ctx, sqlUploadAbort, now, uploadID); err != nil {
			return internalErr("files: abort upload failed")
		}
		if _, err := tx.Exec(ctx, sqlUploadPartsDel, uploadID); err != nil {
			return internalErr("files: clear upload parts failed")
		}
		u.Status = "aborted"
		u.UpdatedAt = now
		out = uploadView(u)
		cleanup = true
		return nil
	})
	if cleanup {
		s.cleanupUploadDir(uploadID)
	}
	if txe != nil {
		return UploadView{}, txe
	}
	return out, nil
}

// ExpireUploads marks every open upload past expires_at as expired and
// removes its temp files (TTL sweep, plan §2.4). It returns the expired ids.
func (s *Service) ExpireUploads(ctx context.Context) ([]string, *errors.Error) {
	now := s.nowUnix()
	var expiredIDs []string
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		if _, err := tx.Exec(ctx, sqlUploadExpireDue, now, now); err != nil {
			return internalErr("files: expire due uploads failed")
		}
		return tx.Query(ctx, sqlUploadExpiredIDs, []any{now}, func(scan func(dest ...any) error) error {
			var id string
			if err := scan(&id); err != nil {
				return err
			}
			expiredIDs = append(expiredIDs, id)
			return nil
		})
	})
	if txe != nil {
		return nil, txe
	}
	for _, id := range expiredIDs {
		_ = s.withTx(ctx, func(tx *store.DomainTx) error {
			_, _ = tx.Exec(ctx, sqlUploadPartsDel, id)
			return nil
		})
		s.cleanupUploadDir(id)
	}
	return expiredIDs, nil
}
