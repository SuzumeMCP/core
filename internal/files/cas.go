package files

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// blobRel returns the root-relative path of a blob: <sha[:2]>/<sha>.
// The caller must have validated sha as 64 lowercase hex characters.
func blobRel(sha string) string {
	return filepath.Join(sha[:2], sha)
}

// shaFromBlobRel validates that rel is a canonical blob path and returns sha.
func validBlobSHA(sha string) bool { return validSHA256Hex(sha) }

func (s *Service) blobRoot() (*os.Root, error) {
	if err := os.MkdirAll(s.blobDir, 0o750); err != nil {
		return nil, err
	}
	return os.OpenRoot(s.blobDir)
}

// createTempBlob creates a temporary file under <blobDir>/tmp and returns its
// root-relative path plus the open Root and file. The caller writes, syncs and
// closes f, then closes root.
func (s *Service) createTempBlob() (*os.Root, *os.File, string, string, *errors.Error) {
	root, err := s.blobRoot()
	if err != nil {
		return nil, nil, "", "", internalErr("files: open blob storage failed")
	}
	if err := root.MkdirAll("tmp", 0o750); err != nil {
		_ = root.Close()
		return nil, nil, "", "", internalErr("files: create blob temp directory failed")
	}
	suffix, err := randHex(8)
	if err != nil {
		_ = root.Close()
		return nil, nil, "", "", internalErr("files: prepare temp name failed")
	}
	name := "tmp/" + suffix + ".tmp"
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, nil, "", "", internalErr("files: create blob temp file failed")
	}
	return root, f, name, suffix, nil
}

// finishTempBlob fsyncs and closes f (returning its hash and size).
func finishTempBlob(f *os.File, h io.Writer, size int64) *errors.Error {
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return internalErr("files: sync blob temp file failed")
	}
	if err := f.Close(); err != nil {
		return internalErr("files: close blob temp file failed")
	}
	_ = h
	_ = size
	return nil
}

// writeTempBytes writes data as a temp blob and returns its rel path, sha and
// size (the caller keeps ownership of the returned Root until install/remove).
func (s *Service) writeTempBytes(data []byte) (*os.Root, string, string, int64, *errors.Error) {
	root, f, rel, _, e := s.createTempBlob()
	if e != nil {
		return nil, "", "", 0, e
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), bytes.NewReader(data)); err != nil {
		_ = f.Close()
		_ = root.Remove(rel)
		_ = root.Close()
		return nil, "", "", 0, internalErr("files: write blob temp file failed")
	}
	if e := finishTempBlob(f, nil, 0); e != nil {
		_ = root.Remove(rel)
		_ = root.Close()
		return nil, "", "", 0, e
	}
	return root, rel, hex.EncodeToString(h.Sum(nil)), int64(len(data)), nil
}

// installTempBlob moves a temp blob to its content-addressed path inside root
// (idempotent when the final file already exists).
func installTempBlob(root *os.Root, rel, sha string) error {
	if !validBlobSHA(sha) {
		return os.ErrInvalid
	}
	dir := sha[:2]
	if err := root.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	final := blobRel(sha)
	if _, err := root.Lstat(final); err == nil {
		_ = root.Remove(rel)
		return nil
	}
	if err := root.Rename(rel, final); err != nil {
		if _, serr := root.Lstat(final); serr == nil {
			_ = root.Remove(rel)
			return nil
		}
		return err
	}
	return nil
}

// detectMime picks the MIME type from an explicit override, the file name
// extension, or the payload (text detected via UTF-8 validity).
func detectMime(name, override string, content []byte) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	if ext := path.Ext(name); ext != "" {
		if mt := mime.TypeByExtension(ext); mt != "" {
			return mt
		}
	}
	if len(content) > 0 && utf8.Valid(content) && !bytes.ContainsRune(content, 0) {
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

// textLineCount returns the line count for text payloads (nil for binary).
func textLineCount(mimeType string, content []byte) *int {
	if !isTextMime(mimeType) {
		return nil
	}
	n := lineCountOf(content)
	if n == 0 {
		return nil
	}
	return &n
}

// WriteFile creates a new server file or a new generation of an existing one
// under /server/*. Content is stored in the CAS (identical bytes share one
// blob). IfMatch is checked against the current latest generation and a
// mismatch is SV_FIL402. Append preserves the detected charset/BOM/CRLF and
// never reads the whole existing file into memory.
func (s *Service) WriteFile(ctx context.Context, in WriteInput) (File, *errors.Error) {
	norm, e := ValidatePath(in.Path, PathInput{
		Mode: in.Mode, CaseSensitive: in.CaseSensitive, PathStyle: in.PathStyle, NodeID: in.NodeID,
	})
	if e != nil {
		return File{}, e
	}
	if strings.HasPrefix(norm, "/nodes/") {
		res, me := s.ResolveMount(ctx, norm)
		if me != nil {
			return File{}, me
		}
		if ce := CheckMountWrite(res, strings.TrimSpace(in.IfMatch) != ""); ce != nil {
			return File{}, ce
		}
		mime := strings.TrimSpace(in.MimeType)
		if mime == "" {
			if _, base, ok := parentAndBase(norm); ok {
				mime = detectMime(base, "", in.Content)
			}
		}
		if ce := CheckMountMime(res, mime); ce != nil {
			return File{}, ce
		}
		return File{}, errCode("NP_OPS709", "node file writes are dispatched to the node in a later release")
	}
	if !strings.HasPrefix(norm, "/server/") {
		return File{}, errCode("SV_FIL101", "server writes must be under /server/")
	}
	folder, name, ok := parentAndBase(norm)
	if !ok {
		return File{}, errCode("SV_FIL101", "path does not name a file")
	}
	sett := s.settings(ctx)
	if in.Append {
		return s.appendFile(ctx, in, folder, name, norm, sett)
	}
	if in.MimeType == "" {
		in.MimeType = detectMime(name, in.MimeType, in.Content)
	}
	if !MimeAllowed(sett.AllowedMime, in.MimeType) {
		return File{}, errCode("SV_FIL104", "MIME type is not allowed by settings.allowed_mime")
	}
	lineCount := textLineCount(in.MimeType, in.Content)
	root, rel, sha, size, te := s.writeTempBytes(in.Content)
	if te != nil {
		return File{}, te
	}
	defer func() { _ = root.Close() }()
	f, ce := s.commitFileFromTemp(ctx, root, rel, sha, size, folder, name, in.MimeType, in.PrincipalID, in.IfMatch, lineCount, sett)
	if ce != nil {
		_ = root.Remove(rel)
		return File{}, ce
	}
	return f, nil
}

// commitFileFromTemp inserts the blob (quota-checked), creates the new
// generation and installs the blob file. It runs one BEGIN IMMEDIATE tx.
func (s *Service) commitFileFromTemp(ctx context.Context, root *os.Root, rel, sha string, size int64,
	folder, name, mimeType, ownerID, ifMatch string, lineCount *int, sett runtimeSettings) (File, *errors.Error) {
	now := s.nowUnix()
	newID, gerr := s.gen.New(platform.PrefixFile)
	if gerr != nil {
		return File{}, internalErr("files: generate file id failed")
	}
	var out File
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		if _, e := insertBlobTx(ctx, tx, sha, size, now, sett.StorageMaxBytes); e != nil {
			return e
		}
		existing, found, err := txFileOne(ctx, tx, sqlFileLatestByName, []any{folder, name})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if strings.TrimSpace(ifMatch) != "" {
			if !found || !MatchIfMatch(ifMatch, existing.BlobSHA256, existing.Version) {
				return errCode("SV_FIL402", "if_match does not match the current file version")
			}
		}
		logicalID := newID
		version := 1
		if found {
			logicalID = existing.LogicalID
			_, err := tx.Exec(ctx, sqlFileClearLatest, logicalID)
			if err != nil {
				return internalErr("files: clear latest version failed")
			}
			maxV, err := txInt64(ctx, tx, sqlFileMaxVersion, []any{logicalID})
			if err != nil {
				return internalErr("files: next version lookup failed")
			}
			if maxV < 0 || maxV > 1<<30 {
				return internalErr("files: invalid version sequence")
			}
			version = int(maxV) + 1
		}
		if err := ensureFoldersTx(ctx, tx, folder, ownerID, now); err != nil {
			return internalErr("files: ensure folders failed")
		}
		if _, err := tx.Exec(ctx, sqlFileInsert, newID, logicalID, version, folder, name,
			sha, size, mimeType, nullZeroIntPtr(lineCount), ownerID, now, now); err != nil {
			return internalErr("files: insert file failed")
		}
		if err := refreshRefCountTx(ctx, tx, sha, now); err != nil {
			return internalErr("files: refresh blob ref_count failed")
		}
		if err := installTempBlob(root, rel, sha); err != nil {
			return internalErr("files: install blob failed")
		}
		out = File{
			ID: newID, LogicalID: logicalID, Version: version, IsLatest: true,
			FolderPath: folder, Name: name, Path: folder + "/" + name,
			BlobSHA256: sha, Size: size, MimeType: mimeType, LineCount: lineCount,
			OwnerID: ownerID, CreatedAt: now, UpdatedAt: now,
		}
		return nil
	})
	if txe != nil {
		return File{}, txe
	}
	return out, nil
}

func nullZeroIntPtr(p *int) any {
	if p == nil || *p <= 0 {
		return nil
	}
	return *p
}

// appendFile streams the existing blob to a temp blob, appends new content
// encoded in the detected charset and commits a new generation.
func (s *Service) appendFile(ctx context.Context, in WriteInput, folder, name, norm string, sett runtimeSettings) (File, *errors.Error) {
	// Look up the existing latest file and blob in a short tx.
	var existing File
	var existingBlob Blob
	hasExisting := false
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		f, found, err := txFileOne(ctx, tx, sqlFileLatestByName, []any{folder, name})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if !found {
			return errCode("SV_FIL301", "file does not exist")
		}
		if strings.TrimSpace(in.IfMatch) != "" && !MatchIfMatch(in.IfMatch, f.BlobSHA256, f.Version) {
			return errCode("SV_FIL402", "if_match does not match the current file version")
		}
		b, bfound, berr := txBlobGet(ctx, tx, f.BlobSHA256)
		if berr != nil || !bfound {
			return internalErr("files: blob lookup failed")
		}
		existing = f
		existingBlob = b
		hasExisting = true
		return nil
	})
	if txe != nil {
		return File{}, txe
	}
	if !hasExisting {
		return File{}, errCode("SV_FIL301", "file does not exist")
	}
	if !MimeAllowed(sett.AllowedMime, existing.MimeType) {
		return File{}, errCode("SV_FIL104", "MIME type is not allowed by settings.allowed_mime")
	}
	// Size limit first: the resulting blob must fit the storage quota.
	if int64(len(in.Content)) > sett.StorageMaxBytes || existingBlob.Size > sett.StorageMaxBytes-int64(len(in.Content)) {
		return File{}, errCode("SV_FIL501", "storage_max_bytes capacity exceeded")
	}
	root, err := s.blobRoot()
	if err != nil {
		return File{}, internalErr("files: open blob storage failed")
	}
	defer func() { _ = root.Close() }()
	src, oerr := root.Open(blobRel(existingBlob.SHA256))
	if oerr != nil {
		return File{}, internalErr("files: open blob failed")
	}
	defer func() { _ = src.Close() }()
	// Peek the head for charset detection without consuming it.
	br := bufio.NewReaderSize(src, 4096)
	head, _ := br.Peek(4096)
	charset := DetectCharset(head)
	chunk, cerr := prepareAppendChunk(head, charset, in.Content)
	if cerr != nil {
		chunk = in.Content
	}
	tRoot, tf, rel, _, te := s.createTempBlob()
	if te != nil {
		return File{}, te
	}
	_ = charset
	_ = norm
	h := sha256.New()
	cw := &countWriter{}
	if _, err := io.Copy(io.MultiWriter(tf, h, cw), br); err != nil {
		_ = tf.Close()
		_ = tRoot.Remove(rel)
		_ = tRoot.Close()
		return File{}, internalErr("files: copy existing blob failed")
	}
	if _, err := tf.Write(chunk); err != nil {
		_ = tf.Close()
		_ = tRoot.Remove(rel)
		_ = tRoot.Close()
		return File{}, internalErr("files: append content failed")
	}
	if _, err := h.Write(chunk); err != nil {
		_ = tf.Close()
		_ = tRoot.Remove(rel)
		_ = tRoot.Close()
		return File{}, internalErr("files: hash append failed")
	}
	cw.n += int64(len(chunk))
	if e := finishTempBlob(tf, nil, 0); e != nil {
		_ = tRoot.Remove(rel)
		_ = tRoot.Close()
		return File{}, e
	}
	sha := hex.EncodeToString(h.Sum(nil))
	now := s.nowUnix()
	newID, gerr := s.gen.New(platform.PrefixFile)
	if gerr != nil {
		_ = tRoot.Remove(rel)
		_ = tRoot.Close()
		return File{}, internalErr("files: generate file id failed")
	}
	mimeType := existing.MimeType
	lineCount := existing.LineCount
	if isTextMime(mimeType) && charset != CharsetUTF16LE && charset != CharsetUTF16BE {
		total := lineCountApprox(existing.LineCount, in.Content)
		lineCount = &total
	}
	var out File
	ce := s.withTx(ctx, func(tx *store.DomainTx) error {
		if _, e := insertBlobTx(ctx, tx, sha, cw.n, now, sett.StorageMaxBytes); e != nil {
			return e
		}
		logicalID := existing.LogicalID
		if _, err := tx.Exec(ctx, sqlFileClearLatest, logicalID); err != nil {
			return internalErr("files: clear latest version failed")
		}
		maxV, err := txInt64(ctx, tx, sqlFileMaxVersion, []any{logicalID})
		if err != nil || maxV < 0 || maxV > 1<<30 {
			return internalErr("files: next version lookup failed")
		}
		version := int(maxV) + 1
		if _, err := tx.Exec(ctx, sqlFileInsert, newID, logicalID, version, folder, name,
			sha, cw.n, mimeType, nullZeroIntPtr(lineCount), existing.OwnerID, now, now); err != nil {
			return internalErr("files: insert file failed")
		}
		if err := refreshRefCountTx(ctx, tx, sha, now); err != nil {
			return internalErr("files: refresh blob ref_count failed")
		}
		if err := installTempBlob(tRoot, rel, sha); err != nil {
			return internalErr("files: install blob failed")
		}
		out = File{
			ID: newID, LogicalID: logicalID, Version: version, IsLatest: true,
			FolderPath: folder, Name: name, Path: folder + "/" + name,
			BlobSHA256: sha, Size: cw.n, MimeType: mimeType, LineCount: lineCount,
			OwnerID: existing.OwnerID, CreatedAt: now, UpdatedAt: now,
		}
		return nil
	})
	if ce != nil {
		_ = tRoot.Remove(rel)
		_ = tRoot.Close()
		return File{}, ce
	}
	_ = tRoot.Close()
	return out, nil
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

func lineCountApprox(prev *int, added []byte) int {
	base := 0
	if prev != nil {
		base = *prev
	}
	addedLines := bytes.Count(added, []byte{'\n'})
	if len(added) > 0 && added[len(added)-1] != '\n' {
		// The last partial line continues or adds one line: keep the previous
		// count plus new newlines, at least one.
		if addedLines == 0 && base == 0 {
			return 1
		}
	}
	if base+addedLines == 0 && len(added) > 0 {
		return 1
	}
	return base + addedLines
}

// GetFile returns one file generation by id (including non-latest versions).
func (s *Service) GetFile(ctx context.Context, id string) (File, *errors.Error) {
	var out File
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		f, found, err := txFileOne(ctx, tx, sqlFileGet, []any{id})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if !found {
			return errCode("SV_FIL301", "file does not exist")
		}
		out = f
		return nil
	})
	if txe != nil {
		return File{}, txe
	}
	return out, nil
}

// ListFiles lists latest active files (Console GET /console/v0/files).
func (s *Service) ListFiles(ctx context.Context, filter ListFilter) ([]File, *errors.Error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > maxFileListLimit {
		limit = maxFileListLimit
	}
	folder := strings.TrimSpace(filter.Folder)
	var out []File
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		inc := boolInt(filter.IncludeDeleted)
		files, err := txFiles(ctx, tx, sqlFileListAll, []any{inc, folder, folder, folder, folder, limit})
		if err != nil {
			return internalErr("files: list failed")
		}
		out = files
		return nil
	})
	if txe != nil {
		return nil, txe
	}
	if out == nil {
		out = []File{}
	}
	return out, nil
}

// Versions lists every generation of the logical file id belongs to, newest
// first.
func (s *Service) Versions(ctx context.Context, id string) ([]VersionView, *errors.Error) {
	var out []VersionView
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		f, found, err := txFileOne(ctx, tx, sqlFileGet, []any{id})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if !found {
			return errCode("SV_FIL301", "file does not exist")
		}
		rows, err := txFiles(ctx, tx, sqlFileVersions, []any{f.LogicalID})
		if err != nil {
			return internalErr("files: versions lookup failed")
		}
		for _, r := range rows {
			out = append(out, VersionView{File: r, SHA256: r.BlobSHA256, ETag: r.ETag()})
		}
		return nil
	})
	if txe != nil {
		return nil, txe
	}
	if out == nil {
		out = []VersionView{}
	}
	return out, nil
}

// Restore creates a new generation whose content is the blob of the given
// older generation (旧世代復元→新 version). Restoring the current latest
// active generation is a no-op returning it.
func (s *Service) Restore(ctx context.Context, id, actorID string) (File, *errors.Error) {
	now := s.nowUnix()
	newID, gerr := s.gen.New(platform.PrefixFile)
	if gerr != nil {
		return File{}, internalErr("files: generate file id failed")
	}
	var out File
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		target, found, err := txFileOne(ctx, tx, sqlFileGet, []any{id})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if !found {
			return errCode("SV_FIL302", "file version does not exist")
		}
		if target.IsLatest && target.DeletedAt == nil {
			out = target
			return nil
		}
		if _, err := tx.Exec(ctx, sqlFileClearLatest, target.LogicalID); err != nil {
			return internalErr("files: clear latest version failed")
		}
		maxV, err := txInt64(ctx, tx, sqlFileMaxVersion, []any{target.LogicalID})
		if err != nil || maxV < 0 || maxV > 1<<30 {
			return internalErr("files: next version lookup failed")
		}
		version := int(maxV) + 1
		newLogical := target.LogicalID
		if _, err := tx.Exec(ctx, sqlFileInsert, newID, newLogical, version, target.FolderPath, target.Name,
			target.BlobSHA256, target.Size, target.MimeType, nullZeroIntPtr(target.LineCount), target.OwnerID, now, now); err != nil {
			return internalErr("files: insert restored version failed")
		}
		if err := refreshRefCountTx(ctx, tx, target.BlobSHA256, now); err != nil {
			return internalErr("files: refresh blob ref_count failed")
		}
		_ = actorID
		out = File{
			ID: newID, LogicalID: newLogical, Version: version, IsLatest: true,
			FolderPath: target.FolderPath, Name: target.Name, Path: target.Path,
			BlobSHA256: target.BlobSHA256, Size: target.Size, MimeType: target.MimeType,
			LineCount: target.LineCount, OwnerID: target.OwnerID, CreatedAt: now, UpdatedAt: now,
		}
		return nil
	})
	if txe != nil {
		return File{}, txe
	}
	return out, nil
}

// DeleteFile logically deletes the logical file of the given generation:
// every live generation is marked deleted_at and is_latest=0. Versions and
// blobs are retained (削除は論理削除と世代保持方針).
func (s *Service) DeleteFile(ctx context.Context, id string) *errors.Error {
	now := s.nowUnix()
	return s.withTx(ctx, func(tx *store.DomainTx) error {
		target, found, err := txFileOne(ctx, tx, sqlFileGet, []any{id})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if !found {
			return errCode("SV_FIL301", "file does not exist")
		}
		n, err := tx.Exec(ctx, sqlFileDeleteLogical, now, target.LogicalID)
		if err != nil {
			return internalErr("files: delete file failed")
		}
		if n == 0 {
			return errCode("SV_FIL301", "file does not exist")
		}
		return nil
	})
}

// ReadRange returns up to length bytes of a file generation starting at
// offset (PR-D1 byte-range reads). Unlike ReadFile it never fails because
// more bytes exist beyond the window: offset at or past the size yields an
// empty slice, and a window past the end is clamped to the file size.
func (s *Service) ReadRange(ctx context.Context, id string, offset, length int64) ([]byte, File, *errors.Error) {
	f, e := s.GetFile(ctx, id)
	if e != nil {
		return nil, File{}, e
	}
	if offset < 0 {
		offset = 0
	}
	if offset >= f.Size {
		return []byte{}, f, nil
	}
	if length < 0 || length > f.Size-offset {
		length = f.Size - offset
	}
	if length == 0 {
		return []byte{}, f, nil
	}
	if !validBlobSHA(f.BlobSHA256) {
		return nil, File{}, errCode("SV_FIL301", "invalid blob digest")
	}
	root, err := s.blobRoot()
	if err != nil {
		return nil, File{}, internalErr("files: open blob storage failed")
	}
	defer func() { _ = root.Close() }()
	fh, oerr := root.Open(blobRel(f.BlobSHA256))
	if oerr != nil {
		return nil, File{}, errCode("SV_FIL301", "blob content does not exist")
	}
	defer func() { _ = fh.Close() }()
	if _, serr := fh.Seek(offset, io.SeekStart); serr != nil {
		return nil, File{}, internalErr("files: seek blob failed")
	}
	buf := make([]byte, length)
	n, rerr := io.ReadFull(fh, buf)
	if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
		return nil, File{}, internalErr("files: read blob failed")
	}
	return buf[:n], f, nil
}

// ReadFile returns the full content of a file generation up to maxBytes
// (0 means the blob size). It is used by tests and by the server processors.
func (s *Service) ReadFile(ctx context.Context, id string, maxBytes int64) ([]byte, File, *errors.Error) {
	f, e := s.GetFile(ctx, id)
	if e != nil {
		return nil, File{}, e
	}
	if maxBytes <= 0 || maxBytes > f.Size {
		maxBytes = f.Size
	}
	data, re := s.readBlob(f.BlobSHA256, maxBytes)
	if re != nil {
		return nil, File{}, re
	}
	return data, f, nil
}

// readBlob reads at most maxBytes of a blob through os.Root.
func (s *Service) readBlob(sha string, maxBytes int64) ([]byte, *errors.Error) {
	if !validBlobSHA(sha) {
		return nil, errCode("SV_FIL301", "invalid blob digest")
	}
	root, err := s.blobRoot()
	if err != nil {
		return nil, internalErr("files: open blob storage failed")
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(blobRel(sha))
	if err != nil {
		return nil, errCode("SV_FIL301", "blob content does not exist")
	}
	defer func() { _ = f.Close() }()
	if maxBytes < 0 {
		maxBytes = 0
	}
	if maxBytes > 1<<30 {
		maxBytes = 1 << 30
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, internalErr("files: read blob failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, errCode("SV_REQ501", "blob exceeds the read limit")
	}
	return data, nil
}

// rootFile couples an open CAS blob file with the os.Root it was opened from
// so that both are closed together. It implements io.ReadSeekCloser.
type rootFile struct {
	*os.File
	root *os.Root
}

func (f *rootFile) Close() error {
	ferr := f.File.Close()
	rerr := f.root.Close()
	if ferr != nil {
		return ferr
	}
	return rerr
}

// OpenBlob opens a CAS blob for streaming reads (share delivery and WebDAV
// GET). The caller must Close the returned reader. A missing or malformed blob
// is SV_FIL301.
func (s *Service) OpenBlob(sha string) (io.ReadSeekCloser, *errors.Error) {
	if !validBlobSHA(sha) {
		return nil, errCode("SV_FIL301", "invalid blob digest")
	}
	root, err := s.blobRoot()
	if err != nil {
		return nil, internalErr("files: open blob storage failed")
	}
	f, err := root.Open(blobRel(sha))
	if err != nil {
		_ = root.Close()
		return nil, errCode("SV_FIL301", "blob content does not exist")
	}
	return &rootFile{File: f, root: root}, nil
}

// Stats returns the storage/quota summary for GET /console/v0/files/stats.
// The storage usage is SUM(blobs.size) + SUM(open uploads.reserved_bytes);
// the dedicated screenshot area is reported separately and is not part of
// the normal quota.
func (s *Service) Stats(ctx context.Context) (Stats, *errors.Error) {
	sett := s.settings(ctx)
	out := Stats{
		StorageMaxBytes:    sett.StorageMaxBytes,
		ScreenshotMaxBytes: s.shotMax,
		ScreenshotMaxCount: sett.ScreenshotMaxCount,
		ScreenshotTTLSec:   sett.ScreenshotTTLSec,
	}
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		blobBytes, reserved, err := usageBytesTx(ctx, tx)
		if err != nil {
			return internalErr("files: stats usage failed")
		}
		out.BlobBytes = blobBytes
		out.UploadReservedBytes = reserved
		out.StorageUsedBytes = blobBytes + reserved
		if v, err := txInt64(ctx, tx, sqlBlobCount, nil); err == nil {
			out.BlobCount = boundedInt(v)
		}
		var latestCount, versionCount int64
		if err := tx.Query(ctx, sqlFileCounts, nil, func(scan func(dest ...any) error) error {
			return scan(&latestCount, &versionCount)
		}); err != nil {
			return internalErr("files: stats file counts failed")
		}
		out.FileCount = boundedInt(latestCount)
		out.VersionCount = boundedInt(versionCount)
		if v, err := txInt64(ctx, tx, sqlFolderCount, nil); err == nil {
			out.FolderCount = boundedInt(v)
		}
		if v, err := txInt64(ctx, tx, `SELECT COUNT(*) FROM share_links`, nil); err == nil {
			out.ShareCount = boundedInt(v)
		}
		now := s.nowUnix()
		if v, err := txInt64(ctx, tx, `SELECT COUNT(*) FROM share_links WHERE revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at > ?) AND hits < max_hits`, []any{now}); err == nil {
			out.ActiveShareCount = boundedInt(v)
		}
		if v, err := txInt64(ctx, tx, `SELECT COUNT(*) FROM uploads WHERE status = 'open'`, nil); err == nil {
			out.OpenUploadCount = boundedInt(v)
		}
		return nil
	})
	if txe != nil {
		return Stats{}, txe
	}
	shots := s.screenshotUsage()
	out.ScreenshotCount = shots.count
	out.ScreenshotBytes = shots.bytes
	return out, nil
}
