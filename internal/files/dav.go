package files

import (
	"context"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Read-only WebDAV (/dav/) virtual tree resolution (PR-15). The tree mirrors
// the unified virtual POSIX tree: /server/... comes from the Server CAS files
// table, /nodes/<node_id>/<mount>/... from the declared node_mounts of active
// nodes backed by an optional NodeFS bridge. This file only resolves entries;
// authorization filtering (server_file.* / node_file.* grants and deny_paths)
// is applied by the /dav/ entry package through internal/authz.
//
// Every DAVEntry returned by DAVStat / DAVList carries canonical Path and Name
// values: rows read back from the Server database (folders.path, files.name /
// folder_path, nodes.node_id, node_mounts.mount) or the names reported by the
// NodeFS bridge. Raw request path segments are never copied into a response
// entry, so a WebDAV multistatus never reflects client-supplied path text.
const (
	// DefaultNodeTimeout bounds one NodeFS call (short timeout so an offline
	// or slow Node never stalls a PROPFIND).
	DefaultNodeTimeout = 2 * time.Second
	// DefaultNodeCacheTTL is the listing cache lifetime for Node directories.
	DefaultNodeCacheTTL = 15 * time.Second
	// nodeCacheStaleFactor extends the last good listing for fallback when a
	// Node is offline (cacheTTL × this factor).
	nodeCacheStaleFactor = 8
	nodeCacheMaxEntries  = 1024
	davListLimit         = 1000
	davFolderLimit       = 5000
)

// NodeEntry is one directory entry reported by a NodeFS bridge.
type NodeEntry struct {
	Name     string
	IsDir    bool
	Size     int64
	ModTime  int64
	MimeType string
	ETag     string
}

// NodeFS is the optional bridge to a Node filesystem for the read-only WebDAV
// view under /nodes/<node_id>/<mount>/.... Paths are virtual paths of the
// unified tree (for example /nodes/node_abc/c/Users/docs). The Server ships no
// Node file transport yet: nil means every Node is treated as offline (mount
// directories are listed, their contents are empty, a direct GET of a node
// file answers 503 SV_SYS901).
type NodeFS interface {
	List(ctx context.Context, nodeID, vpath string) ([]NodeEntry, error)
	Stat(ctx context.Context, nodeID, vpath string) (NodeEntry, bool, error)
	Open(ctx context.Context, nodeID, vpath string) (io.ReadCloser, NodeEntry, error)
}

// NodeFSConnected reports whether a live NodeFS bridge is installed. With no
// bridge (the production wiring, PR-E5) every Node is treated as offline: its
// declared mount directories are listed, their contents are empty, and a
// direct GET of a Node file answers 503 SV_SYS901 (spec v0.1 §2.7).
func (s *Service) NodeFSConnected() bool {
	return s != nil && s.nodeFS != nil
}

// DAVEntry describes one resource of the /dav/ virtual tree.
type DAVEntry struct {
	Path     string // canonical virtual path: /, /server, /server/a.txt, /nodes/...
	Name     string
	IsDir    bool
	Size     int64
	ModTime  int64
	MimeType string
	SHA256   string
	ETag     string
	// NodeID is non-empty for every entry below /nodes/.
	NodeID string
	// screenshotNode is set for entries of the /server/screenshots area so
	// DAVOpen streams them from the screenshot store instead of the CAS
	// blobs (which never hold screenshot bytes).
	screenshotNode string
}

type nodeCacheEntry struct {
	entries    []NodeEntry
	canonical  string
	expiresAt  int64
	staleUntil int64
}

// DAVEnabled reports whether read-only WebDAV (/dav/) is switched on
// (files.webdav_enabled, default true).
func (s *Service) DAVEnabled() bool {
	if s.cfg == nil {
		return true
	}
	return s.cfg.Files.WebDAVEnabled
}

// isDAVNoiseName reports whether name is an OS metadata file that WebDAV
// listing must hide (desktop.ini, AppleDouble ._* files and the other Explorer/
// Finder debris).
func isDAVNoiseName(name string) bool {
	low := strings.ToLower(name)
	if low == "desktop.ini" || low == "thumbs.db" || low == ".ds_store" {
		return true
	}
	return strings.HasPrefix(name, "._")
}

func davBaseName(vpath string) string {
	if vpath == "/" || vpath == "" {
		return ""
	}
	return path.Base(vpath)
}

func splitNodeVpath(vpath string) (nodeID, rest string) {
	if !strings.HasPrefix(vpath, "/nodes/") {
		return "", ""
	}
	r := strings.TrimPrefix(vpath, "/nodes/")
	if i := strings.IndexByte(r, '/'); i >= 0 {
		return r[:i], r[i:]
	}
	return r, ""
}

func nodeMountPath(nodeID, mount string) string {
	mnt := strings.TrimRight(strings.TrimSpace(mount), "/")
	if mnt != "" && !strings.HasPrefix(mnt, "/") {
		mnt = "/" + mnt
	}
	return "/nodes/" + nodeID + mnt
}

func folderParent(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func relSegments(rel string) []string {
	rel = strings.Trim(rel, "/")
	if rel == "" {
		return nil
	}
	parts := strings.Split(rel, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// DAVStat resolves one virtual path. exists=false means the path does not
// exist in the virtual tree (the caller maps it to 404). A Node transport
// failure surfaces as SV_SYS901 only for a direct stat of a node-backed path;
// listing treats it as an empty/stale directory instead.
func (s *Service) DAVStat(ctx context.Context, vpath string) (DAVEntry, bool, *errors.Error) {
	switch {
	case vpath == "/" || vpath == "/server" || vpath == "/nodes":
		return DAVEntry{Path: vpath, Name: davBaseName(vpath), IsDir: true}, true, nil
	case strings.HasPrefix(vpath, "/server/"):
		return s.davServerStat(ctx, vpath)
	case strings.HasPrefix(vpath, "/nodes/"):
		return s.davNodeStat(ctx, vpath)
	default:
		return DAVEntry{}, false, nil
	}
}

func (s *Service) davScreenshotStat(ctx context.Context, vpath string) (DAVEntry, bool, *errors.Error) {
	if vpath == ScreenshotAreaPath {
		metas, e := s.ScreenshotList(ctx)
		if e != nil {
			return DAVEntry{}, false, e
		}
		if len(metas) == 0 {
			return DAVEntry{}, false, nil
		}
		return DAVEntry{Path: ScreenshotAreaPath, Name: "screenshots", IsDir: true}, true, nil
	}
	if !strings.HasPrefix(vpath, screenshotAreaPrefix) {
		return DAVEntry{}, false, nil
	}
	rest := strings.TrimPrefix(vpath, screenshotAreaPrefix)
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		// /server/screenshots/<node_id>
		if !validNodeRefID(rest) {
			return DAVEntry{}, false, nil
		}
		metas, e := s.ScreenshotListForNode(ctx, rest)
		if e != nil {
			return DAVEntry{}, false, e
		}
		if len(metas) == 0 {
			return DAVEntry{}, false, nil
		}
		return DAVEntry{Path: ScreenshotAreaPath + "/" + rest, Name: rest, IsDir: true}, true, nil
	}
	nodeID, name := rest[:i], rest[i+1:]
	if !validNodeRefID(nodeID) || !validScreenshotName(name) {
		return DAVEntry{}, false, nil
	}
	meta, found, e := s.ScreenshotByName(ctx, nodeID, name)
	if e != nil {
		return DAVEntry{}, false, e
	}
	if !found {
		return DAVEntry{}, false, nil
	}
	return screenshotDAVEntry(meta), true, nil
}

func screenshotDAVEntry(m ScreenshotMeta) DAVEntry {
	return DAVEntry{
		Path: ScreenshotPublicPath(m), Name: m.Name, IsDir: false, Size: m.Size,
		ModTime: m.CreatedAt, MimeType: ScreenshotMimeType(m.Name), SHA256: m.SHA256,
		ETag: `"` + m.SHA256 + `"`, screenshotNode: m.NodeID,
	}
}

func (s *Service) davScreenshotList(ctx context.Context, vpath string) ([]DAVEntry, bool, *errors.Error) {
	if vpath == ScreenshotAreaPath {
		metas, e := s.ScreenshotList(ctx)
		if e != nil {
			return nil, false, e
		}
		if len(metas) == 0 {
			return nil, false, nil
		}
		seen := map[string]bool{}
		out := make([]DAVEntry, 0, len(metas))
		for _, m := range metas {
			if m.NodeID == "" || seen[m.NodeID] {
				continue
			}
			seen[m.NodeID] = true
			out = append(out, DAVEntry{Path: ScreenshotAreaPath + "/" + m.NodeID, Name: m.NodeID, IsDir: true})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out, true, nil
	}
	rest := strings.TrimPrefix(vpath, screenshotAreaPrefix)
	if rest == "" || strings.Contains(rest, "/") || !validNodeRefID(rest) {
		return nil, false, nil
	}
	metas, e := s.ScreenshotListForNode(ctx, rest)
	if e != nil {
		return nil, false, e
	}
	if len(metas) == 0 {
		return nil, false, nil
	}
	out := make([]DAVEntry, 0, len(metas))
	for _, m := range metas {
		out = append(out, screenshotDAVEntry(m))
	}
	return out, true, nil
}

func (s *Service) davServerStat(ctx context.Context, vpath string) (DAVEntry, bool, *errors.Error) {
	if IsScreenshotAreaPath(vpath) {
		return s.davScreenshotStat(ctx, vpath)
	}
	folder, name, ok := parentAndBase(vpath)
	var out DAVEntry
	found := false
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		if ok && !isDAVNoiseName(name) {
			f, ffound, err := txFileLatestByName(ctx, tx, folder, name)
			if err != nil {
				return internalErr("files: dav stat failed")
			}
			if ffound && f.DeletedAt == nil {
				// Canonical path/name come from the DB row (f.Path is built
				// from the stored folder_path and name), never from the URL.
				out = DAVEntry{
					Path: f.Path, Name: f.Name, IsDir: false, Size: f.Size, ModTime: f.UpdatedAt,
					MimeType: f.MimeType, SHA256: f.BlobSHA256, ETag: f.ETag(),
				}
				found = true
				return nil
			}
		}
		n1, err := tx.DAVFolderExists(ctx, vpath)
		if err != nil {
			return internalErr("files: dav stat failed")
		}
		if n1 == 0 {
			n2, err := tx.DAVFileSubtreeExists(ctx, vpath)
			if err != nil {
				return internalErr("files: dav stat failed")
			}
			n3, err := tx.DAVFolderSubtreeExists(ctx, vpath)
			if err != nil {
				return internalErr("files: dav stat failed")
			}
			if n2 == 0 && n3 == 0 {
				return nil
			}
		}
		// Canonical folder path from the database: the folders row, or the
		// common stored prefix of a descendant file's folder_path.
		stored := ""
		var rowPath string
		haveRow, qerr := tx.DAVFolderPath(ctx, vpath, &rowPath)
		if qerr != nil {
			return internalErr("files: dav stat failed")
		}
		if haveRow {
			stored = rowPath
		} else {
			var sample string
			haveSample, serr := tx.DAVSubtreeSample(ctx, vpath, &sample)
			if serr != nil {
				return internalErr("files: dav stat failed")
			}
			if haveSample && len(sample) > len(vpath) {
				stored = sample[:len(vpath)]
				if len(stored) > 0 && stored[len(stored)-1] == '/' {
					stored = strings.TrimRight(stored, "/")
				}
			}
		}
		if stored == "" || isDAVNoiseName(davBaseName(stored)) {
			return nil
		}
		out = DAVEntry{Path: stored, Name: davBaseName(stored), IsDir: true}
		found = true
		return nil
	})
	if txe != nil {
		return DAVEntry{}, false, txe
	}
	return out, found, nil
}

// davCanonicalNodeEntry walks the NodeFS-reported names along relSegs from
// canonicalRoot and returns the canonical path and the final NodeEntry. This
// rebuilds the path from NodeFS names only, so the result never echoes raw
// request path segments.
func (s *Service) davCanonicalNodeEntry(ctx context.Context, nodeID, canonicalRoot string, segs []string) (string, NodeEntry, bool, *errors.Error) {
	cur := canonicalRoot
	var last NodeEntry
	for i, seg := range segs {
		cand := cur + "/" + seg
		ne, ok, e := s.nodeStat(ctx, nodeID, cand)
		if e != nil {
			return "", NodeEntry{}, false, e
		}
		if !ok || ne.Name == "" || ne.Name == "." || ne.Name == ".." || strings.ContainsAny(ne.Name, "/\\") {
			return "", NodeEntry{}, false, nil
		}
		cur = cur + "/" + ne.Name
		last = ne
		if i == len(segs)-1 {
			break
		}
		if !ne.IsDir {
			return "", NodeEntry{}, false, nil
		}
	}
	return cur, last, true, nil
}

func (s *Service) davNodeStat(ctx context.Context, vpath string) (DAVEntry, bool, *errors.Error) {
	nodeID, rest := splitNodeVpath(vpath)
	if nodeID == "" {
		return DAVEntry{}, false, nil
	}
	n, err := s.st.NodeGet(ctx, nodeID)
	if err != nil || n.Status != "active" {
		return DAVEntry{}, false, nil
	}
	nodeDirPath := "/nodes/" + n.NodeID
	if rest == "" {
		return DAVEntry{Path: nodeDirPath, Name: n.NodeID, IsDir: true, NodeID: n.NodeID}, true, nil
	}
	res, me := s.ResolveMount(ctx, vpath)
	if me != nil {
		return DAVEntry{}, false, nil
	}
	canonicalRoot := nodeMountPath(n.NodeID, res.Mount.Mount)
	if res.RelPath == "/" || res.RelPath == "" {
		return DAVEntry{Path: canonicalRoot, Name: davBaseName(canonicalRoot), IsDir: true, NodeID: n.NodeID}, true, nil
	}
	segs := relSegments(res.RelPath)
	if len(segs) == 0 {
		return DAVEntry{Path: canonicalRoot, Name: davBaseName(canonicalRoot), IsDir: true, NodeID: n.NodeID}, true, nil
	}
	canonical, ne, ok, ce := s.davCanonicalNodeEntry(ctx, n.NodeID, canonicalRoot, segs)
	if ce != nil {
		return DAVEntry{}, false, ce
	}
	if !ok {
		return DAVEntry{}, false, nil
	}
	if isDAVNoiseName(ne.Name) {
		return DAVEntry{}, false, nil
	}
	return DAVEntry{
		Path: canonical, Name: ne.Name, IsDir: ne.IsDir, Size: ne.Size,
		ModTime: ne.ModTime, MimeType: ne.MimeType, ETag: ne.ETag, NodeID: n.NodeID,
	}, true, nil
}

// DAVList lists the direct children of a virtual directory. exists=false means
// vpath is not a directory in the virtual tree. Entries are unfiltered by
// authorization (the /dav/ entry drops anything outside the principal's
// grants/deny_paths).
func (s *Service) DAVList(ctx context.Context, vpath string) ([]DAVEntry, bool, *errors.Error) {
	switch {
	case vpath == "/":
		return []DAVEntry{
			{Path: "/server", Name: "server", IsDir: true},
			{Path: "/nodes", Name: "nodes", IsDir: true},
		}, true, nil
	case vpath == "/server":
		return s.davServerList(ctx, vpath, true)
	case strings.HasPrefix(vpath, "/server/"):
		return s.davServerList(ctx, vpath, false)
	case vpath == "/nodes":
		return s.davNodesList(ctx)
	case strings.HasPrefix(vpath, "/nodes/"):
		return s.davNodeDirList(ctx, vpath)
	default:
		return nil, false, nil
	}
}

func (s *Service) davServerList(ctx context.Context, vpath string, isRoot bool) ([]DAVEntry, bool, *errors.Error) {
	if IsScreenshotAreaPath(vpath) {
		return s.davScreenshotList(ctx, vpath)
	}
	var folders []string
	var files []File
	exists := isRoot
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		if !isRoot {
			n1, err := tx.DAVFolderExists(ctx, vpath)
			if err != nil {
				return internalErr("files: dav list failed")
			}
			n2, err := tx.DAVFileSubtreeExists(ctx, vpath)
			if err != nil {
				return internalErr("files: dav list failed")
			}
			n3, err := tx.DAVFolderSubtreeExists(ctx, vpath)
			if err != nil {
				return internalErr("files: dav list failed")
			}
			if n1 == 0 && n2 == 0 && n3 == 0 {
				return nil
			}
			exists = true
		}
		if err := tx.DAVFolders(ctx, davFolderLimit, func(scan func(dest ...any) error) error {
			var p string
			if serr := scan(&p); serr != nil {
				return serr
			}
			folders = append(folders, p)
			return nil
		}); err != nil {
			return internalErr("files: dav list failed")
		}
		list, err := txDAVFiles(ctx, tx, vpath, davListLimit)
		if err != nil {
			return internalErr("files: dav list failed")
		}
		files = list
		return nil
	})
	if txe != nil {
		return nil, false, txe
	}
	if !exists {
		return nil, false, nil
	}
	out := make([]DAVEntry, 0, len(files)+4)
	seen := map[string]bool{}
	for _, fp := range folders {
		if folderParent(fp) != vpath || fp == vpath {
			continue
		}
		name := path.Base(fp)
		if isDAVNoiseName(name) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, DAVEntry{Path: fp, Name: name, IsDir: true})
	}
	for _, f := range files {
		if isDAVNoiseName(f.Name) || seen[f.Name] {
			continue
		}
		seen[f.Name] = true
		out = append(out, DAVEntry{
			Path: f.Path, Name: f.Name, IsDir: false, Size: f.Size, ModTime: f.UpdatedAt,
			MimeType: f.MimeType, SHA256: f.BlobSHA256, ETag: f.ETag(),
		})
	}
	if isRoot {
		// The dedicated screenshot area appears under /server only while at
		// least one screenshot exists (an empty area is not advertised).
		if metas, me := s.ScreenshotList(ctx); me == nil && len(metas) > 0 {
			out = append(out, DAVEntry{Path: ScreenshotAreaPath, Name: "screenshots", IsDir: true})
		}
	}
	return out, true, nil
}

func (s *Service) davNodesList(ctx context.Context) ([]DAVEntry, bool, *errors.Error) {
	nodes, err := s.st.NodeList(ctx, "", false)
	if err != nil {
		return nil, false, internalErr("files: dav list nodes failed")
	}
	out := make([]DAVEntry, 0, len(nodes))
	for _, n := range nodes {
		mounts, merr := s.st.NodeMountsList(ctx, n.NodeID)
		if merr != nil || len(mounts) == 0 {
			continue
		}
		out = append(out, DAVEntry{Path: "/nodes/" + n.NodeID, Name: n.NodeID, IsDir: true, NodeID: n.NodeID})
	}
	return out, true, nil
}

func (s *Service) davNodeDirList(ctx context.Context, vpath string) ([]DAVEntry, bool, *errors.Error) {
	nodeID, rest := splitNodeVpath(vpath)
	if nodeID == "" {
		return nil, false, nil
	}
	n, err := s.st.NodeGet(ctx, nodeID)
	if err != nil || n.Status != "active" {
		return nil, false, nil
	}
	nodeDirPath := "/nodes/" + n.NodeID
	if rest == "" {
		// Node directory: one collection per declared mount. A root mount
		// ("/" or "") contributes the NodeFS entries at the node root itself.
		mounts, merr := s.st.NodeMountsList(ctx, n.NodeID)
		if merr != nil {
			return nil, false, internalErr("files: dav list mounts failed")
		}
		out := make([]DAVEntry, 0, len(mounts))
		seen := map[string]bool{}
		addNodeEntries := func(base string, entries []NodeEntry) {
			for _, ne := range entries {
				if ne.Name == "" || ne.Name == "." || ne.Name == ".." || isDAVNoiseName(ne.Name) || strings.ContainsAny(ne.Name, "/\\") {
					continue
				}
				child := base + "/" + ne.Name
				if seen[child] {
					continue
				}
				seen[child] = true
				out = append(out, nodeEntryToDAV(child, ne, n.NodeID))
			}
		}
		for _, m := range mounts {
			mnt := strings.TrimRight(strings.TrimSpace(m.Mount), "/")
			mp := nodeMountPath(n.NodeID, mnt)
			if mnt == "" || mp == nodeDirPath {
				entries, canonical := s.nodeList(ctx, n.NodeID, vpath, nodeDirPath)
				if canonical == "" {
					canonical = nodeDirPath
				}
				addNodeEntries(canonical, entries)
				continue
			}
			if seen[mp] {
				continue
			}
			seen[mp] = true
			out = append(out, DAVEntry{Path: mp, Name: path.Base(mp), IsDir: true, NodeID: n.NodeID})
		}
		return out, true, nil
	}
	res, me := s.ResolveMount(ctx, vpath)
	if me != nil {
		return nil, false, nil
	}
	canonicalRoot := nodeMountPath(n.NodeID, res.Mount.Mount)
	segs := relSegments(res.RelPath)
	var canonicalDir string
	exists := false
	if len(segs) == 0 {
		canonicalDir = canonicalRoot
		exists = true
	} else {
		if s.nodeFS == nil {
			return nil, false, nil
		}
		cd, ne, ok, ce := s.davCanonicalNodeEntry(ctx, n.NodeID, canonicalRoot, segs)
		if ce != nil {
			// Offline / slow node: serve the cached listing (with its cached
			// canonical path) when available; otherwise an empty directory.
			entries, canonical := s.nodeList(ctx, n.NodeID, vpath, "")
			out := make([]DAVEntry, 0, len(entries))
			if canonical != "" {
				for _, e := range entries {
					if e.Name == "" || e.Name == "." || e.Name == ".." || isDAVNoiseName(e.Name) || strings.ContainsAny(e.Name, "/\\") {
						continue
					}
					out = append(out, nodeEntryToDAV(canonical+"/"+e.Name, e, n.NodeID))
				}
			}
			return out, true, nil
		}
		if !ok || !ne.IsDir {
			return nil, false, nil
		}
		canonicalDir = cd
		exists = true
	}
	if !exists {
		return nil, false, nil
	}
	raw, canonical := s.nodeList(ctx, n.NodeID, vpath, canonicalDir)
	if canonical == "" {
		canonical = canonicalDir
	}
	out := make([]DAVEntry, 0, len(raw))
	for _, ne := range raw {
		if ne.Name == "" || ne.Name == "." || ne.Name == ".." || isDAVNoiseName(ne.Name) || strings.ContainsAny(ne.Name, "/\\") {
			continue
		}
		out = append(out, nodeEntryToDAV(canonical+"/"+ne.Name, ne, n.NodeID))
	}
	return out, exists, nil
}

func nodeEntryToDAV(childPath string, ne NodeEntry, nodeID string) DAVEntry {
	return DAVEntry{
		Path: childPath, Name: ne.Name, IsDir: ne.IsDir, Size: ne.Size,
		ModTime: ne.ModTime, MimeType: ne.MimeType, ETag: ne.ETag, NodeID: nodeID,
	}
}

// DAVOpen opens the content of a file entry for GET/HEAD on /dav/. Server
// entries stream from the CAS blob; node entries read through NodeFS with the
// short node timeout (503 SV_SYS901 when the node/transport is unavailable).
func (s *Service) DAVOpen(ctx context.Context, entry DAVEntry) (io.ReadCloser, *errors.Error) {
	if entry.IsDir {
		return nil, errCode("SV_FIL301", "entry is a collection")
	}
	if entry.screenshotNode != "" {
		return s.openScreenshotFile(entry.screenshotNode, entry.SHA256)
	}
	if entry.NodeID != "" {
		if s.nodeFS == nil {
			return nil, errCode("SV_SYS901", "node is unavailable")
		}
		cctx, cancel := context.WithTimeout(ctx, s.nodeTimeout)
		rc, _, err := s.nodeFS.Open(cctx, entry.NodeID, entry.Path)
		cancel()
		if err != nil {
			return nil, errCode("SV_SYS901", "node is unavailable")
		}
		return rc, nil
	}
	return s.OpenBlob(entry.SHA256)
}

func (s *Service) nodeStat(ctx context.Context, nodeID, vpath string) (NodeEntry, bool, *errors.Error) {
	if s.nodeFS == nil {
		return NodeEntry{}, false, errCode("SV_SYS901", "node is unavailable")
	}
	cctx, cancel := context.WithTimeout(ctx, s.nodeTimeout)
	ne, ok, err := s.nodeFS.Stat(cctx, nodeID, vpath)
	cancel()
	if err != nil {
		return NodeEntry{}, false, errCode("SV_SYS901", "node is unavailable")
	}
	return ne, ok, nil
}

func (s *Service) putNodeCache(key, canonical string, entries []NodeEntry, now int64) string {
	ttl := s.nodeCacheTTL.Nanoseconds()
	s.nodeMu.Lock()
	defer s.nodeMu.Unlock()
	if s.nodeCache == nil {
		s.nodeCache = map[string]nodeCacheEntry{}
	}
	if len(s.nodeCache) >= nodeCacheMaxEntries {
		s.nodeCache = map[string]nodeCacheEntry{}
	}
	s.nodeCache[key] = nodeCacheEntry{
		entries:    append([]NodeEntry(nil), entries...),
		canonical:  canonical,
		expiresAt:  now + ttl,
		staleUntil: now + ttl*nodeCacheStaleFactor,
	}
	return canonical
}

// nodeList returns the cached or freshly fetched listing of one Node
// directory together with its canonical path. A slow or offline Node never
// blocks longer than nodeTimeout; the last good listing is served stale for a
// bounded time, otherwise the directory is reported as empty.
func (s *Service) nodeList(ctx context.Context, nodeID, vpath, canonical string) ([]NodeEntry, string) {
	key := nodeID + "\x00" + vpath
	now := s.clock.Now().UnixNano()
	s.nodeMu.Lock()
	if ce, ok := s.nodeCache[key]; ok && now < ce.expiresAt {
		out := append([]NodeEntry(nil), ce.entries...)
		c := ce.canonical
		s.nodeMu.Unlock()
		if c == "" {
			c = canonical
		}
		return out, c
	}
	s.nodeMu.Unlock()
	if s.nodeFS == nil {
		return []NodeEntry{}, s.putNodeCache(key, canonical, []NodeEntry{}, now)
	}
	cctx, cancel := context.WithTimeout(ctx, s.nodeTimeout)
	list, err := s.nodeFS.List(cctx, nodeID, vpath)
	cancel()
	if err == nil {
		c := s.putNodeCache(key, canonical, list, now)
		return append([]NodeEntry(nil), list...), c
	}
	s.nodeMu.Lock()
	if ce, ok := s.nodeCache[key]; ok && now < ce.staleUntil {
		out := append([]NodeEntry(nil), ce.entries...)
		c := ce.canonical
		s.nodeMu.Unlock()
		if c == "" {
			c = canonical
		}
		return out, c
	}
	s.nodeMu.Unlock()
	return []NodeEntry{}, canonical
}
