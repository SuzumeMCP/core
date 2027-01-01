package files

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"image"
	_ "image/gif"  // register GIF decoder for image.DecodeConfig
	_ "image/jpeg" // register JPEG decoder for image.DecodeConfig
	_ "image/png"  // register PNG decoder for image.DecodeConfig
	"io"
	"os"
	"path"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Server-processing limits (zip bomb / extract guards).
const (
	maxSearchLimit               = 500
	maxArchiveFiles              = 10000
	maxExtractEntries            = 10000
	maxExtractFileBytes    int64 = 256 << 20
	maxExtractTotalBytes   int64 = 1 << 30
	maxExtractCompressRate int64 = 100
)

// SearchInput is the input of Search (file_search).
type SearchInput struct {
	Folder string
	Query  string
	Limit  int
}

// Search matches latest active files whose name or path contains Query
// (case-insensitive) under Folder (default /server). The metadata query runs
// in a short transaction.
func (s *Service) Search(ctx context.Context, in SearchInput) ([]File, *errors.Error) {
	folder := strings.TrimSpace(in.Folder)
	if folder != "" {
		norm, e := ValidatePath(folder, PathInput{Mode: "posix"})
		if e != nil {
			return nil, e
		}
		folder = norm
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}
	q := strings.ToLower(strings.TrimSpace(in.Query))
	var all []File
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		files, err := txFiles(ctx, tx, sqlFileList, []any{0, folder, folder, folder, folder, maxSearchLimit})
		if err != nil {
			return internalErr("files: search failed")
		}
		all = files
		return nil
	})
	if txe != nil {
		return nil, txe
	}
	// Do not size the allocation from the caller-provided limit.
	out := make([]File, 0)
	for _, f := range all {
		if q != "" && !strings.Contains(strings.ToLower(f.Name), q) && !strings.Contains(strings.ToLower(f.Path), q) {
			continue
		}
		out = append(out, f)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ArchiveInput is the input of Archive (file_archive).
type ArchiveInput struct {
	PrincipalID string
	// Paths are virtual /server paths (files or folders).
	Paths []string
}

// ArchiveResult is the stored CAS blob of the created zip archive.
type ArchiveResult struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Entries int    `json:"entries"`
}

// Archive creates a zip archive of the selected /server files as a new CAS
// blob. File metadata is gathered in a short tx; the zip bytes are produced
// and hashed outside any transaction, then the blob is committed with the
// quota check.
func (s *Service) Archive(ctx context.Context, in ArchiveInput) (ArchiveResult, *errors.Error) {
	if len(in.Paths) == 0 {
		return ArchiveResult{}, errCode("SV_REQ102", "paths are required")
	}
	sett := s.settings(ctx)
	// Gather metadata in a short tx.
	var selected []File
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		all, err := txFiles(ctx, tx, sqlFileList, []any{0, "", "", "", "", maxArchiveFiles})
		if err != nil {
			return internalErr("files: archive lookup failed")
		}
		seen := map[string]bool{}
		add := func(f File) error {
			if seen[f.ID] {
				return nil
			}
			seen[f.ID] = true
			selected = append(selected, f)
			if len(selected) > maxArchiveFiles {
				return errCode("SV_REQ102", "too many files for one archive")
			}
			return nil
		}
		for _, raw := range in.Paths {
			norm, e := ValidatePath(raw, PathInput{Mode: "posix"})
			if e != nil {
				return e
			}
			if !strings.HasPrefix(norm, "/server/") {
				return errCode("SV_FIL101", "archive paths must be under /server/")
			}
			matched := false
			for _, f := range all {
				if f.Path == norm {
					if err := add(f); err != nil {
						return err
					}
					matched = true
				} else if strings.HasPrefix(f.Path, norm+"/") {
					if err := add(f); err != nil {
						return err
					}
					matched = true
				}
			}
			if !matched {
				return errCode("SV_FIL301", "archive input path does not exist")
			}
		}
		return nil
	})
	if txe != nil {
		return ArchiveResult{}, txe
	}
	if len(selected) == 0 {
		return ArchiveResult{}, errCode("SV_FIL301", "no files matched for the archive")
	}
	var totalBytes int64
	for _, f := range selected {
		totalBytes += f.Size
		if totalBytes > sett.StorageMaxBytes {
			return ArchiveResult{}, errCode("SV_FIL501", "archive input exceeds storage_max_bytes")
		}
	}
	bRoot, tf, tmpRel, _, te := s.createTempBlob()
	if te != nil {
		return ArchiveResult{}, te
	}
	defer func() { _ = bRoot.Close() }()
	h := sha256.New()
	cw := &countWriter{}
	zw := zip.NewWriter(io.MultiWriter(tf, h, cw))
	blobRoot, berr := s.blobRoot()
	if berr != nil {
		_ = zw.Close()
		_ = tf.Close()
		_ = bRoot.Remove(tmpRel)
		return ArchiveResult{}, internalErr("files: open blob storage failed")
	}
	defer func() { _ = blobRoot.Close() }()
	usedNames := map[string]int{}
	for _, f := range selected {
		entry := strings.TrimPrefix(f.Path, "/server/")
		if entry == "" || strings.HasPrefix(entry, "/") {
			_ = zw.Close()
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return ArchiveResult{}, errCode("SV_FIL101", "invalid archive entry name")
		}
		if n := usedNames[entry]; n > 0 {
			ext := path.Ext(entry)
			entry = strings.TrimSuffix(entry, ext) + "-" + itoa(n+1) + ext
		}
		usedNames[entry]++
		w, cerr := zw.Create(entry)
		if cerr != nil {
			_ = zw.Close()
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return ArchiveResult{}, internalErr("files: create archive entry failed")
		}
		if !validBlobSHA(f.BlobSHA256) {
			_ = zw.Close()
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return ArchiveResult{}, internalErr("files: archive input has an invalid blob digest")
		}
		b, oerr := blobRoot.Open(blobRel(f.BlobSHA256))
		if oerr != nil {
			_ = zw.Close()
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return ArchiveResult{}, internalErr("files: open blob for archive failed")
		}
		_, cpErr := io.Copy(w, io.LimitReader(b, f.Size+1))
		_ = b.Close()
		if cpErr != nil {
			_ = zw.Close()
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			return ArchiveResult{}, internalErr("files: copy blob into archive failed")
		}
	}
	if cerr := zw.Close(); cerr != nil {
		_ = tf.Close()
		_ = bRoot.Remove(tmpRel)
		return ArchiveResult{}, internalErr("files: finalize archive failed")
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		_ = bRoot.Remove(tmpRel)
		return ArchiveResult{}, internalErr("files: sync archive failed")
	}
	if err := tf.Close(); err != nil {
		_ = bRoot.Remove(tmpRel)
		return ArchiveResult{}, internalErr("files: close archive failed")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	now := s.nowUnix()
	txe = s.withTx(ctx, func(tx *store.DomainTx) error {
		if _, e := insertBlobTx(ctx, tx, sum, cw.n, now, sett.StorageMaxBytes); e != nil {
			return e
		}
		if err := installTempBlob(bRoot, tmpRel, sum); err != nil {
			return internalErr("files: install archive blob failed")
		}
		return nil
	})
	if txe != nil {
		_ = bRoot.Remove(tmpRel)
		return ArchiveResult{}, txe
	}
	return ArchiveResult{SHA256: sum, Size: cw.n, Entries: len(selected)}, nil
}

// ExtractInput is the input of Extract (file_extract).
type ExtractInput struct {
	PrincipalID string
	SHA256      string
	// Folder is the destination folder under /server (default /server/extracted).
	Folder string
}

// ExtractResult lists the files created by Extract.
type ExtractResult struct {
	Files      []File `json:"files"`
	Entries    int    `json:"entries"`
	TotalBytes int64  `json:"total_bytes"`
}

type extractEntry struct {
	rel  string
	size int64
	file *zip.File
}

// Extract expands a zip archive stored in the CAS into new /server files.
//
// Zip Slip (absolute paths, drive letters, ".." segments), symlinks/special
// files and Zip Bombs (entry count, single-entry size, total expanded size,
// compression ratio) are rejected fail-closed with SV_FIL103 before any byte
// is written. Decompression and hashing run outside any transaction; only the
// metadata commit of each extracted file uses a short tx.
func (s *Service) Extract(ctx context.Context, in ExtractInput) (ExtractResult, *errors.Error) {
	sett := s.settings(ctx)
	sha := strings.ToLower(strings.TrimSpace(in.SHA256))
	if !validSHA256Hex(sha) {
		return ExtractResult{}, errCode("SV_REQ102", "sha256 must be 64 lowercase hex characters")
	}
	dest := strings.TrimSpace(in.Folder)
	if dest == "" {
		dest = "/server/extracted"
	}
	normDest, de := ValidatePath(dest, PathInput{Mode: "posix"})
	if de != nil {
		return ExtractResult{}, de
	}
	if normDest != "/server" && !strings.HasPrefix(normDest, "/server/") {
		return ExtractResult{}, errCode("SV_FIL101", "extract destination must be under /server/")
	}
	blobRoot, berr := s.blobRoot()
	if berr != nil {
		return ExtractResult{}, internalErr("files: open blob storage failed")
	}
	defer func() { _ = blobRoot.Close() }()
	zf, oerr := blobRoot.Open(blobRel(sha))
	if oerr != nil {
		return ExtractResult{}, errCode("SV_FIL301", "archive blob does not exist")
	}
	defer func() { _ = zf.Close() }()
	fi, serr := zf.Stat()
	if serr != nil {
		return ExtractResult{}, internalErr("files: stat archive blob failed")
	}
	zr, zerr := zip.NewReader(zf, fi.Size())
	if zerr != nil {
		return ExtractResult{}, errCode("SV_FIL103", "archive is not a valid zip file")
	}
	maxTotal := maxExtractTotalBytes
	if sett.StorageMaxBytes > 0 && sett.StorageMaxBytes < maxTotal {
		maxTotal = sett.StorageMaxBytes
	}
	maxFile := maxExtractFileBytes
	if maxTotal < maxFile {
		maxFile = maxTotal
	}
	// Pre-validate every entry before writing anything.
	if len(zr.File) > maxExtractEntries {
		return ExtractResult{}, errCode("SV_FIL103", "archive contains too many entries")
	}
	var entries []extractEntry
	var declaredTotal uint64
	for _, f := range zr.File {
		rel, e := safeZipEntryName(f.Name)
		if e != nil {
			return ExtractResult{}, e
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return ExtractResult{}, errCode("SV_FIL103", "archive contains a symlink entry")
		}
		if f.FileInfo().IsDir() || strings.HasSuffix(rel, "/") {
			continue
		}
		if mode&os.ModeType != 0 {
			return ExtractResult{}, errCode("SV_FIL103", "archive contains a special file entry")
		}
		if rel == "" {
			return ExtractResult{}, errCode("SV_FIL103", "archive entry has an empty name")
		}
		uncomp := f.UncompressedSize64
		comp := f.CompressedSize64
		if uncomp > uint64(maxFile) {
			return ExtractResult{}, errCode("SV_FIL103", "archive entry exceeds the maximum extracted size")
		}
		if uncomp > 0 && comp == 0 {
			return ExtractResult{}, errCode("SV_FIL103", "archive entry has an invalid compression ratio")
		}
		if comp > 0 && uncomp/comp > uint64(maxExtractCompressRate) {
			return ExtractResult{}, errCode("SV_FIL103", "archive entry compression ratio exceeds the limit")
		}
		if uncomp > 0 && declaredTotal > uint64(maxTotal)-uncomp {
			return ExtractResult{}, errCode("SV_FIL103", "archive expands beyond the total size limit")
		}
		declaredTotal += uncomp
		entries = append(entries, extractEntry{rel: strings.TrimSuffix(rel, "/"), size: int64(uncomp), file: f})
	}
	res := ExtractResult{Files: []File{}, Entries: len(entries)}
	var actualTotal int64
	for _, ent := range entries {
		rc, oerr := ent.file.Open()
		if oerr != nil {
			return res, errCode("SV_FIL103", "archive entry could not be opened")
		}
		bRoot, tf, tmpRel, _, te := s.createTempBlob()
		if te != nil {
			_ = rc.Close()
			return res, te
		}
		h := sha256.New()
		cw := &countWriter{}
		n, cpErr := io.Copy(io.MultiWriter(tf, h, cw), io.LimitReader(rc, maxFile+1))
		_ = rc.Close()
		if cpErr != nil {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, errCode("SV_FIL103", "archive entry could not be decompressed")
		}
		if n > maxFile || n > maxExtractFileBytes {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, errCode("SV_FIL103", "archive entry exceeds the maximum extracted size")
		}
		if actualTotal+n > maxTotal {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, errCode("SV_FIL103", "archive expands beyond the total size limit")
		}
		if ferr := tf.Sync(); ferr != nil {
			_ = tf.Close()
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, internalErr("files: sync extracted file failed")
		}
		if cerr := tf.Close(); cerr != nil {
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, internalErr("files: close extracted file failed")
		}
		// Commit the extracted entry as a new file under the destination folder.
		full := normDest + "/" + ent.rel
		if normDest == "/server" {
			full = "/server/" + ent.rel
		}
		folder, name, ok := parentAndBase(full)
		if !ok {
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, errCode("SV_FIL103", "archive entry maps to an invalid path")
		}
		mimeType := detectMime(name, "", nil)
		entrySHA := hex.EncodeToString(h.Sum(nil))
		f, ce := s.commitFileFromTemp(ctx, bRoot, tmpRel, entrySHA, cw.n, folder, name, mimeType, in.PrincipalID, "", nil, sett)
		if ce != nil {
			_ = bRoot.Remove(tmpRel)
			_ = bRoot.Close()
			return res, ce
		}
		_ = bRoot.Close()
		actualTotal += cw.n
		res.TotalBytes += cw.n
		res.Files = append(res.Files, f)
	}
	return res, nil
}

// safeZipEntryName validates one zip entry name against Zip Slip: absolute
// paths, drive letters, backslash traversal, ".." segments, control characters
// and Windows device names are rejected with SV_FIL103. Backslashes are
// normalized to "/" before the check.
func safeZipEntryName(name string) (string, *errors.Error) {
	if name == "" || len(name) > maxPathBytes {
		return "", errCode("SV_FIL103", "archive entry name is empty or too long")
	}
	for _, r := range name {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", errCode("SV_FIL103", "archive entry name contains a control character")
		}
	}
	n := strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(n, "/") {
		return "", errCode("SV_FIL103", "archive entry uses an absolute path (zip slip)")
	}
	if len(n) >= 2 && n[1] == ':' {
		c := n[0]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return "", errCode("SV_FIL103", "archive entry uses a drive letter (zip slip)")
		}
	}
	segs := strings.Split(n, "/")
	clean := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", errCode("SV_FIL103", "archive entry escapes its folder (zip slip)")
		}
		if strings.ContainsAny(seg, ":\\\x00") {
			return "", errCode("SV_FIL103", "archive entry has an invalid segment")
		}
		clean = append(clean, seg)
	}
	isDir := strings.HasSuffix(n, "/")
	out := strings.Join(clean, "/")
	if isDir && out != "" {
		out += "/"
	}
	return out, nil
}

// ProbeResult is the outcome of Probe (file_probe).
type ProbeResult struct {
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	MimeType  string `json:"mime_type"`
	Kind      string `json:"kind"` // text | image
	Width     int    `json:"width,omitempty"`
	Height    int    `json:"height,omitempty"`
	LineCount *int   `json:"line_count,omitempty"`
	Charset   string `json:"charset,omitempty"`
	Format    string `json:"format,omitempty"`
}

// Probe inspects a CAS blob (file_probe). Text (charset + line count) and
// PNG/JPEG/GIF images (dimensions) are probed with the standard library.
// Audio/video and formats needing ffprobe answer SV_FIL901 PROBE_UNAVAILABLE.
func (s *Service) Probe(ctx context.Context, sha string) (ProbeResult, *errors.Error) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !validSHA256Hex(sha) {
		return ProbeResult{}, errCode("SV_REQ102", "sha256 must be 64 lowercase hex characters")
	}
	var size int64
	mimeType := ""
	fileName := ""
	found := false
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		b, ok, err := txBlobGet(ctx, tx, sha)
		if err != nil {
			return internalErr("files: blob lookup failed")
		}
		if !ok {
			return errCode("SV_FIL301", "blob does not exist")
		}
		size = b.Size
		found = true
		var fname, fmime string
		q := `SELECT name, mime_type FROM files WHERE blob_sha256 = ? AND deleted_at IS NULL
			ORDER BY is_latest DESC, updated_at DESC LIMIT 1`
		if err := tx.Query(ctx, q, []any{sha}, func(scan func(dest ...any) error) error {
			return scan(&fname, &fmime)
		}); err != nil {
			return internalErr("files: probe metadata lookup failed")
		}
		fileName, mimeType = fname, fmime
		return nil
	})
	if txe != nil {
		return ProbeResult{}, txe
	}
	if !found {
		return ProbeResult{}, errCode("SV_FIL301", "blob does not exist")
	}
	lowerName := strings.ToLower(fileName)
	if mimeType == "" || mimeType == "application/octet-stream" {
		mimeType = detectMime(lowerName, "", nil)
	}
	for _, ext := range []string{".mp3", ".wav", ".ogg", ".flac", ".aac", ".m4a", ".mp4", ".mkv", ".avi", ".mov", ".webm"} {
		if strings.HasSuffix(lowerName, ext) {
			return ProbeResult{}, errCode("SV_FIL901", "file_probe is unavailable: ffprobe is not installed for media formats")
		}
	}
	if strings.HasPrefix(mimeType, "audio/") || strings.HasPrefix(mimeType, "video/") {
		return ProbeResult{}, errCode("SV_FIL901", "file_probe is unavailable: ffprobe is not installed for media formats")
	}
	root, rerr := s.blobRoot()
	if rerr != nil {
		return ProbeResult{}, internalErr("files: open blob storage failed")
	}
	defer func() { _ = root.Close() }()
	f, oerr := root.Open(blobRel(sha))
	if oerr != nil {
		return ProbeResult{}, errCode("SV_FIL301", "blob content does not exist")
	}
	defer func() { _ = f.Close() }()
	// Sniff the head to classify text vs binary.
	br := bufio.NewReaderSize(f, 64*1024)
	head, _ := br.Peek(64 * 1024)
	textLike := len(head) > 0 && isPlausibleText(head, mimeType)
	if textLike || strings.HasPrefix(mimeType, "text/") {
		cs := DetectCharset(head)
		out := ProbeResult{SHA256: sha, Size: size, MimeType: mimeType, Kind: "text", Charset: string(cs)}
		if len(head) == int(size) {
			text, derr := decodeTextToUTF8(head, cs)
			if derr == nil {
				n := lineCountOf(text)
				out.LineCount = &n
			}
		}
		return out, nil
	}
	if strings.HasPrefix(mimeType, "image/") {
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return ProbeResult{}, internalErr("files: seek blob failed")
		}
		cfg, format, ierr := image.DecodeConfig(io.LimitReader(f, 16<<20))
		if ierr != nil {
			return ProbeResult{}, errCode("SV_FIL901", "file_probe is unavailable for this image format")
		}
		return ProbeResult{SHA256: sha, Size: size, MimeType: mimeType, Kind: "image",
			Width: cfg.Width, Height: cfg.Height, Format: format}, nil
	}
	return ProbeResult{}, errCode("SV_FIL901", "file_probe is unavailable for this format (ffprobe is not installed)")
}

func isPlausibleText(head []byte, mimeType string) bool {
	if strings.HasPrefix(mimeType, "image/") || strings.HasPrefix(mimeType, "audio/") ||
		strings.HasPrefix(mimeType, "video/") || strings.HasPrefix(mimeType, "application/zip") {
		return false
	}
	if DetectCharset(head) == CharsetUTF8 {
		for _, b := range head {
			if b == 0 {
				return false
			}
		}
		return true
	}
	return true
}

// decodeZipName is a helper kept for tests of zip entry names.
