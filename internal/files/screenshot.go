package files

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
)

// ScreenshotMeta is the sidecar metadata of one stored screenshot blob.
type ScreenshotMeta struct {
	SHA256         string `json:"sha256"`
	NodeID         string `json:"node_id"`
	Name           string `json:"name"`
	Size           int64  `json:"size"`
	CreatedAt      int64  `json:"created_at"`
	LastAccessedAt int64  `json:"last_accessed_at"`
}

type screenshotUsageInfo struct {
	count int
	bytes int64
}

func (s *Service) screenshotRoot() (*os.Root, error) {
	if err := os.MkdirAll(s.shotDir, 0o750); err != nil {
		return nil, err
	}
	return os.OpenRoot(s.shotDir)
}

// Screenshot area path helpers. The screenshot area is the read-only
// /server/screenshots/<node_id>/<name> subtree; writes happen only through
// SaveScreenshot and deletions only through DeleteScreenshot.
const screenshotAreaPrefix = "/server/screenshots/"

// ScreenshotAreaPath is the fixed virtual directory of the screenshot area.
const ScreenshotAreaPath = "/server/screenshots"

// ScreenshotPublicPath returns the canonical /server/screenshots/<node_id>/<name>
// virtual path of a stored screenshot.
func ScreenshotPublicPath(m ScreenshotMeta) string {
	return screenshotAreaPrefix + m.NodeID + "/" + m.Name
}

// IsScreenshotAreaPath reports whether a normalized virtual path lies in the
// screenshot area (/server/screenshots or below it).
func IsScreenshotAreaPath(norm string) bool {
	return norm == ScreenshotAreaPath || strings.HasPrefix(norm, screenshotAreaPrefix)
}

// ParseScreenshotPath splits a normalized /server/screenshots/<node_id>/<name>
// path into its node id and file name. It fails closed (SV_FIL101) on a path
// outside the screenshot area, on traversal and on any extra or missing
// segment; the raw request text is validated with ValidatePath first.
func ParseScreenshotPath(raw string) (nodeID, name string, ok bool, e *errors.Error) {
	norm, ve := ValidatePath(raw, PathInput{Mode: "posix", CaseSensitive: true})
	if ve != nil {
		return "", "", false, ve
	}
	if !strings.HasPrefix(norm, screenshotAreaPrefix) {
		return "", "", false, errCode("SV_FIL101", "path is outside the screenshot area")
	}
	rest := strings.TrimPrefix(norm, screenshotAreaPrefix)
	i := strings.IndexByte(rest, '/')
	if i <= 0 || i == len(rest)-1 {
		return "", "", false, errCode("SV_FIL101", "screenshot path must be /server/screenshots/<node_id>/<name>")
	}
	nodeID, name = rest[:i], rest[i+1:]
	if !validNodeRefID(nodeID) || !validScreenshotName(name) {
		return "", "", false, errCode("SV_FIL101", "screenshot path must be /server/screenshots/<node_id>/<name>")
	}
	if norm != screenshotAreaPrefix+nodeID+"/"+name {
		return "", "", false, errCode("SV_FIL101", "screenshot path is not canonical")
	}
	return nodeID, name, true, nil
}

// validScreenshotName requires a single plain file-name segment: no
// separators, no dot segments.
func validScreenshotName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 200 {
		return false
	}
	return !strings.ContainsAny(name, "/\\") && !strings.ContainsRune(name, 0)
}

// ScreenshotMimeType maps a stored screenshot file name to its image MIME
// type (extension based; octet-stream when unknown).
func ScreenshotMimeType(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	}
	return "application/octet-stream"
}

// SaveScreenshot stores the actual bytes of a screenshot under the dedicated
// /server/screenshots/<node_id>/<name> area. The area has its own byte quota
// (ScreenshotMaxBytes) and LRU capacity (settings.screenshot_max_count +
// screenshot_ttl_sec), separate from the normal storage_max_bytes quota: the
// screenshot bytes are never written to the blobs table.
func (s *Service) SaveScreenshot(ctx context.Context, nodeID, name string, data []byte) (ScreenshotMeta, *errors.Error) {
	if !validNodeRefID(nodeID) {
		return ScreenshotMeta{}, errCode("SV_FIL101", "invalid node_id for screenshot path")
	}
	if !validScreenshotName(name) {
		return ScreenshotMeta{}, errCode("SV_FIL101", "screenshot name must be a file name")
	}
	norm, e := ValidatePath(screenshotAreaPrefix+nodeID+"/"+name, PathInput{Mode: "posix"})
	if e != nil {
		return ScreenshotMeta{}, e
	}
	// The normalized path must be exactly the requested one: any rewrite
	// (extra segment, cleaned separator, trailing dot) is refused.
	if norm != screenshotAreaPrefix+nodeID+"/"+name {
		return ScreenshotMeta{}, errCode("SV_FIL101", "screenshot name must be a file name")
	}
	if int64(len(data)) > s.shotMax {
		return ScreenshotMeta{}, errCode("SV_FIL501", "screenshot area quota exceeded")
	}
	sett := s.settings(ctx)
	now := s.nowUnix()
	sha := sha256Hex(data)
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return ScreenshotMeta{}, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(nodeID, 0o750); err != nil {
		return ScreenshotMeta{}, internalErr("files: create screenshot directory failed")
	}
	binRel := nodeID + "/" + sha + ".bin"
	metaRel := nodeID + "/" + sha + ".json"
	meta := ScreenshotMeta{
		SHA256: sha, NodeID: nodeID, Name: path.Base(norm), Size: int64(len(data)),
		CreatedAt: now, LastAccessedAt: now,
	}
	if existing, ok := readScreenshotMeta(root, metaRel); ok {
		meta.CreatedAt = existing.CreatedAt
		meta.Name = existing.Name
	}
	// Write the data file atomically (temp + rename).
	suffix, se := randHex(6)
	if se != nil {
		return ScreenshotMeta{}, internalErr("files: prepare screenshot temp name failed")
	}
	tmpRel := nodeID + "/" + suffix + ".tmp"
	if err := root.WriteFile(tmpRel, data, 0o600); err != nil {
		return ScreenshotMeta{}, internalErr("files: write screenshot failed")
	}
	_ = root.Remove(binRel)
	if err := root.Rename(tmpRel, binRel); err != nil {
		_ = root.Remove(tmpRel)
		return ScreenshotMeta{}, internalErr("files: install screenshot failed")
	}
	if err := writeScreenshotMeta(root, metaRel, meta); err != nil {
		return ScreenshotMeta{}, internalErr("files: write screenshot metadata failed")
	}
	// LRU + TTL sweep.
	s.pruneScreenshots(root, sett, now)
	return meta, nil
}

// TouchScreenshot records an access to a stored screenshot (LRU ordering).
func (s *Service) TouchScreenshot(nodeID, sha string) *errors.Error {
	if !validNodeRefID(nodeID) || !validSHA256Hex(sha) {
		return errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	metaRel := nodeID + "/" + sha + ".json"
	meta, ok := readScreenshotMeta(root, metaRel)
	if !ok {
		return errCode("SV_FIL301", "screenshot does not exist")
	}
	meta.LastAccessedAt = s.nowUnix()
	if err := writeScreenshotMeta(root, metaRel, meta); err != nil {
		return internalErr("files: update screenshot metadata failed")
	}
	return nil
}

// ScreenshotByteQuota returns the dedicated screenshot-area byte quota
// (ScreenshotMaxBytes).
func (s *Service) ScreenshotByteQuota() int64 { return s.shotMax }

// ScreenshotList returns every stored screenshot metadata, newest access
// first. It is a domain-level helper (no Console/MCP exposure in PR-13).
func (s *Service) ScreenshotList(ctx context.Context) ([]ScreenshotMeta, *errors.Error) {
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return nil, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	metas := listScreenshots(root)
	sort.Slice(metas, func(i, j int) bool {
		if metas[i].LastAccessedAt != metas[j].LastAccessedAt {
			return metas[i].LastAccessedAt > metas[j].LastAccessedAt
		}
		return metas[i].SHA256 < metas[j].SHA256
	})
	return metas, nil
}

// PruneScreenshots applies the TTL and LRU capacity rules now.
func (s *Service) PruneScreenshots(ctx context.Context) {
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return
	}
	defer func() { _ = root.Close() }()
	s.pruneScreenshots(root, s.settings(ctx), s.nowUnix())
}

// ScreenshotByNodeSHA returns the metadata of the stored screenshot with the
// given content digest under nodeID (found=false when none exists).
func (s *Service) ScreenshotByNodeSHA(ctx context.Context, nodeID, sha string) (ScreenshotMeta, bool, *errors.Error) {
	if !validNodeRefID(nodeID) || !validSHA256Hex(sha) {
		return ScreenshotMeta{}, false, errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return ScreenshotMeta{}, false, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	m, ok := readScreenshotMeta(root, nodeID+"/"+sha+".json")
	if !ok || !validScreenshotName(m.Name) {
		return ScreenshotMeta{}, false, nil
	}
	return m, true, nil
}

// ScreenshotByName returns the metadata of the stored screenshot with the
// given file name under nodeID.
func (s *Service) ScreenshotByName(ctx context.Context, nodeID, name string) (ScreenshotMeta, bool, *errors.Error) {
	if !validNodeRefID(nodeID) || !validScreenshotName(name) {
		return ScreenshotMeta{}, false, errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return ScreenshotMeta{}, false, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	for _, m := range listScreenshots(root) {
		if m.NodeID == nodeID && m.Name == name {
			return m, true, nil
		}
	}
	return ScreenshotMeta{}, false, nil
}

// ScreenshotListForNode returns the stored screenshots of one node, newest
// access first.
func (s *Service) ScreenshotListForNode(ctx context.Context, nodeID string) ([]ScreenshotMeta, *errors.Error) {
	if !validNodeRefID(nodeID) {
		return nil, errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return nil, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	var out []ScreenshotMeta
	for _, m := range listScreenshots(root) {
		if m.NodeID == nodeID {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastAccessedAt != out[j].LastAccessedAt {
			return out[i].LastAccessedAt > out[j].LastAccessedAt
		}
		return out[i].SHA256 < out[j].SHA256
	})
	return out, nil
}

// ReadScreenshot returns the stored bytes and metadata of a screenshot. The
// access updates the LRU timestamp (best effort). A missing screenshot is
// SV_FIL301.
func (s *Service) ReadScreenshot(ctx context.Context, nodeID, sha string) ([]byte, ScreenshotMeta, *errors.Error) {
	if !validNodeRefID(nodeID) || !validSHA256Hex(sha) {
		return nil, ScreenshotMeta{}, errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return nil, ScreenshotMeta{}, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	meta, ok := readScreenshotMeta(root, nodeID+"/"+sha+".json")
	if !ok {
		return nil, ScreenshotMeta{}, errCode("SV_FIL301", "screenshot does not exist")
	}
	data, rerr := root.ReadFile(nodeID + "/" + sha + ".bin")
	if rerr != nil || sha256Hex(data) != sha {
		return nil, ScreenshotMeta{}, errCode("SV_FIL301", "screenshot does not exist")
	}
	meta.LastAccessedAt = s.nowUnix()
	_ = writeScreenshotMeta(root, nodeID+"/"+sha+".json", meta)
	return data, meta, nil
}

// DeleteScreenshot removes one stored screenshot (bytes and metadata).
// found=false means no such screenshot exists.
func (s *Service) DeleteScreenshot(ctx context.Context, nodeID, sha string) (ScreenshotMeta, bool, *errors.Error) {
	if !validNodeRefID(nodeID) || !validSHA256Hex(sha) {
		return ScreenshotMeta{}, false, errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return ScreenshotMeta{}, false, internalErr("files: open screenshot area failed")
	}
	defer func() { _ = root.Close() }()
	meta, ok := readScreenshotMeta(root, nodeID+"/"+sha+".json")
	if !ok {
		return ScreenshotMeta{}, false, nil
	}
	if err := root.Remove(nodeID + "/" + sha + ".bin"); err != nil && !os.IsNotExist(err) {
		return ScreenshotMeta{}, false, internalErr("files: delete screenshot failed")
	}
	if err := root.Remove(nodeID + "/" + sha + ".json"); err != nil && !os.IsNotExist(err) {
		return ScreenshotMeta{}, false, internalErr("files: delete screenshot metadata failed")
	}
	return meta, true, nil
}

// openScreenshotFile opens the stored bytes of a screenshot for streaming
// reads (DAV). The path is built only from validated identifiers.
func (s *Service) openScreenshotFile(nodeID, sha string) (io.ReadCloser, *errors.Error) {
	if !validNodeRefID(nodeID) || !validSHA256Hex(sha) {
		return nil, errCode("SV_FIL101", "invalid screenshot reference")
	}
	root, rerr := s.screenshotRoot()
	if rerr != nil {
		return nil, internalErr("files: open screenshot area failed")
	}
	f, oerr := root.Open(nodeID + "/" + sha + ".bin")
	_ = root.Close()
	if oerr != nil {
		return nil, errCode("SV_FIL301", "screenshot does not exist")
	}
	return f, nil
}

func (s *Service) screenshotUsage() screenshotUsageInfo {
	root, err := s.screenshotRoot()
	if err != nil {
		return screenshotUsageInfo{}
	}
	defer func() { _ = root.Close() }()
	metas := listScreenshots(root)
	var u screenshotUsageInfo
	for _, m := range metas {
		u.count++
		u.bytes += m.Size
	}
	return u
}

func readScreenshotMeta(root *os.Root, rel string) (ScreenshotMeta, bool) {
	b, err := root.ReadFile(rel)
	if err != nil || len(b) == 0 || len(b) > 64*1024 {
		return ScreenshotMeta{}, false
	}
	var m ScreenshotMeta
	if json.Unmarshal(b, &m) != nil || !validSHA256Hex(m.SHA256) {
		return ScreenshotMeta{}, false
	}
	return m, true
}

func writeScreenshotMeta(root *os.Root, rel string, m ScreenshotMeta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	suffix, rerr := randHex(6)
	if rerr != nil {
		return rerr
	}
	tmp := rel + "." + suffix + ".tmp"
	if err := root.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := root.Rename(tmp, rel); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

// listScreenshots scans the screenshot area for meta sidecars.
func listScreenshots(root *os.Root) []ScreenshotMeta {
	var out []ScreenshotMeta
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if !ent.IsDir() || !validNodeRefID(ent.Name()) {
			continue
		}
		sub, serr := fs.ReadDir(root.FS(), ent.Name())
		if serr != nil {
			continue
		}
		for _, f := range sub {
			name := f.Name()
			if f.IsDir() || !strings.HasSuffix(name, ".json") {
				continue
			}
			rel := ent.Name() + "/" + name
			if m, ok := readScreenshotMeta(root, rel); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// pruneScreenshots removes expired entries (TTL since last access) and evicts
// least-recently-used entries until the count and byte quotas hold.
func (s *Service) pruneScreenshots(root *os.Root, sett runtimeSettings, now int64) {
	metas := listScreenshots(root)
	remove := func(m ScreenshotMeta) {
		_ = root.Remove(m.NodeID + "/" + m.SHA256 + ".bin")
		_ = root.Remove(m.NodeID + "/" + m.SHA256 + ".json")
	}
	kept := metas[:0]
	for _, m := range metas {
		if sett.ScreenshotTTLSec > 0 && now-m.LastAccessedAt > sett.ScreenshotTTLSec {
			remove(m)
			continue
		}
		kept = append(kept, m)
	}
	metas = kept
	sort.Slice(metas, func(i, j int) bool {
		if metas[i].LastAccessedAt != metas[j].LastAccessedAt {
			return metas[i].LastAccessedAt < metas[j].LastAccessedAt
		}
		return metas[i].CreatedAt < metas[j].CreatedAt
	})
	var total int64
	for _, m := range metas {
		total += m.Size
	}
	count := len(metas)
	for _, m := range metas {
		if count <= sett.ScreenshotMaxCount && total <= s.shotMax {
			break
		}
		remove(m)
		count--
		total -= m.Size
	}
}
