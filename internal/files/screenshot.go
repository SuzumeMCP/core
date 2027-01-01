package files

import (
	"context"
	"encoding/json"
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

// SaveScreenshot stores the actual bytes of a screenshot under the dedicated
// /server/screenshots/<node_id>/<name> area. The area has its own byte quota
// (ScreenshotMaxBytes) and LRU capacity (settings.screenshot_max_count +
// screenshot_ttl_sec), separate from the normal storage_max_bytes quota: the
// screenshot bytes are never written to the blobs table.
func (s *Service) SaveScreenshot(ctx context.Context, nodeID, name string, data []byte) (ScreenshotMeta, *errors.Error) {
	if !validNodeRefID(nodeID) {
		return ScreenshotMeta{}, errCode("SV_FIL101", "invalid node_id for screenshot path")
	}
	norm, e := ValidatePath("/server/screenshots/"+nodeID+"/"+name, PathInput{Mode: "posix"})
	if e != nil {
		return ScreenshotMeta{}, e
	}
	if _, _, ok := parentAndBase(norm); !ok {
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
