package files

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Service defaults. The storage quota, share limits and screenshot limits are
// read from the runtime "settings" config document (guardrails Settings);
// when the document or a field is absent these defaults apply.
const (
	// DefaultStorageMaxBytes is the fallback CAS quota when neither the
	// settings document nor the configuration sets a value (1 GiB).
	DefaultStorageMaxBytes int64 = 1 << 30
	// DefaultShareMaxHits is the default max_hits of a share link.
	DefaultShareMaxHits = 3
	// DefaultShareTTLSec is the default share-link TTL (24 h).
	DefaultShareTTLSec = 86400
	// DefaultScreenshotTTLSec is the default screenshot area TTL (24 h).
	DefaultScreenshotTTLSec = 86400
	// DefaultScreenshotMaxCount is the default screenshot area LRU capacity.
	DefaultScreenshotMaxCount = 200
	// DefaultScreenshotMaxBytes is the dedicated screenshot-area byte quota
	// (separate from the normal storage_max_bytes quota).
	DefaultScreenshotMaxBytes int64 = 256 << 20

	// DefaultUploadTTLSec is the multipart upload expiry (24 h).
	DefaultUploadTTLSec int64 = 86400
	// MaxUploadParts bounds the number of parts of one upload.
	MaxUploadParts = 100000
	// MaxDeclaredUploadBytes is the absolute ceiling of an upload declaration.
	MaxDeclaredUploadBytes int64 = 1 << 40
	// DefaultUploadChunkBytes is the fallback per-part body limit (8 MiB).
	DefaultUploadChunkBytes int64 = 8 << 20

	// shareWindowSec is the 30 second hit window of the two-layer counter.
	shareWindowSec int64 = 30
	// maxPathBytes is the maximum accepted path length.
	maxPathBytes = 4096
	// maxFileListLimit bounds list queries.
	maxFileListLimit = 500
)

// Options configures New.
type Options struct {
	Store *store.Store
	Clock platform.Clock
	// Authz is the single authorization engine (nil builds one on Store/Clock).
	Authz *authz.Engine
	// Config supplies limits, feature flags and the trusted-proxy list.
	Config *config.Config
	// IDGen overrides the ULID generator (tests).
	IDGen *platform.Generator
	// IPHashSalt is the ip_hash_salt secret used for IP / User-Agent hashes
	// (HMAC-SHA-256). An empty salt falls back to a fixed domain salt so
	// non-production wiring still starts; production passes the server secret.
	IPHashSalt []byte
	// Trust is the trusted-proxy resolver. Nil trusts nobody, so
	// X-Forwarded-For is ignored.
	Trust *platform.ProxyTrust
	// BlobDir, UploadDir and ScreenshotDir override the storage directories
	// (defaults: <data_dir>/data/blobs, <data_dir>/uploads,
	// <data_dir>/screenshots).
	BlobDir       string
	UploadDir     string
	ScreenshotDir string
	// UploadTTLSec overrides DefaultUploadTTLSec (tests).
	UploadTTLSec int64
	// ScreenshotMaxBytes overrides DefaultScreenshotMaxBytes.
	ScreenshotMaxBytes int64
	// NodeFS is the optional bridge to Node filesystems for the read-only
	// WebDAV /dav/ view (/nodes/<node_id>/<mount>/...). Nil means no node
	// transport is wired: mount directories are listed but are empty and a
	// direct GET of a node file answers 503 SV_SYS901.
	NodeFS NodeFS
	// NodeTimeout bounds one NodeFS List/Stat/Open call (default 2 s).
	NodeTimeout time.Duration
	// NodeCacheTTL is the listing cache lifetime for Node directories
	// (default 15 s).
	NodeCacheTTL time.Duration
}

// Service is the PR-13 files domain. It is safe for concurrent use; every
// state change runs inside one store.WithDomainTx (BEGIN IMMEDIATE)
// transaction, while heavy byte processing (hashing, zipping, extracting)
// runs outside any transaction so the single SQLite write connection is
// never held across large I/O.
type Service struct {
	st      *store.Store
	clock   platform.Clock
	authz   *authz.Engine
	cfg     *config.Config
	gen     *platform.Generator
	salt    []byte
	trust   *platform.ProxyTrust
	blobDir string
	uplDir  string
	shotDir string
	uplTTL  int64
	shotMax int64

	nodeFS       NodeFS
	nodeTimeout  time.Duration
	nodeCacheTTL time.Duration
	nodeMu       sync.Mutex
	nodeCache    map[string]nodeCacheEntry
}

// New builds the files service. A nil Store is rejected so wiring fails fast.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("CO_CFG101").WithDetail("files: store is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	eng := opts.Authz
	if eng == nil {
		eng = authz.New(opts.Store, clock)
	}
	gen := opts.IDGen
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	dataDir := opts.Store.DataDir()
	blobDir := strings.TrimSpace(opts.BlobDir)
	if blobDir == "" {
		blobDir = filepath.Join(dataDir, "data", "blobs")
	}
	uplDir := strings.TrimSpace(opts.UploadDir)
	if uplDir == "" {
		uplDir = filepath.Join(dataDir, "uploads")
	}
	shotDir := strings.TrimSpace(opts.ScreenshotDir)
	if shotDir == "" {
		shotDir = filepath.Join(dataDir, "screenshots")
	}
	for _, d := range []string{blobDir, uplDir, shotDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, errors.New("SV_SYS902").WithDetail("files: create storage directory")
		}
	}
	salt := append([]byte(nil), opts.IPHashSalt...)
	if len(salt) == 0 {
		// Production wiring always passes the ip_hash_salt secret; when a
		// caller runs without one, generate a random per-process salt so no
		// fixed key is ever baked in.
		fresh := make([]byte, 32)
		if _, rerr := rand.Read(fresh); rerr != nil {
			return nil, errors.New("SV_SYS902").WithDetail("files: generate ip hash salt failed")
		}
		salt = fresh
	}
	trust := opts.Trust
	if trust == nil {
		t, _ := platform.NewProxyTrust(nil)
		trust = t
	}
	uplTTL := opts.UploadTTLSec
	if uplTTL <= 0 {
		uplTTL = DefaultUploadTTLSec
	}
	shotMax := opts.ScreenshotMaxBytes
	if shotMax <= 0 {
		shotMax = DefaultScreenshotMaxBytes
	}
	nodeTimeout := opts.NodeTimeout
	if nodeTimeout <= 0 {
		nodeTimeout = DefaultNodeTimeout
	}
	nodeCacheTTL := opts.NodeCacheTTL
	if nodeCacheTTL <= 0 {
		nodeCacheTTL = DefaultNodeCacheTTL
	}
	return &Service{
		st: opts.Store, clock: clock, authz: eng, cfg: opts.Config, gen: gen,
		salt: salt, trust: trust,
		blobDir: blobDir, uplDir: uplDir, shotDir: shotDir,
		uplTTL: uplTTL, shotMax: shotMax,
		nodeFS: opts.NodeFS, nodeTimeout: nodeTimeout, nodeCacheTTL: nodeCacheTTL,
		nodeCache: map[string]nodeCacheEntry{},
	}, nil
}

func (s *Service) nowUnix() int64 { return s.clock.Now().Unix() }

// DataDir exposes the store data directory (core/entries never need paths).
func (s *Service) DataDir() string { return s.st.DataDir() }

// runtimeSettings is the subset of the "settings" config document the files
// domain reads. Unknown or invalid fields fall back to the defaults.
type runtimeSettings struct {
	ShareEnabled       bool
	ShareMaxHits       int
	ShareTTLSec        int64
	StorageMaxBytes    int64
	ScreenshotTTLSec   int64
	ScreenshotMaxCount int
	// AllowedMime is the server-wide MIME allow-list (settings.allowed_mime).
	// Nil or empty allows every MIME type (the catalogue default ["*/*"]).
	AllowedMime []string
}

func (s *Service) settings(ctx context.Context) runtimeSettings {
	out := runtimeSettings{
		ShareEnabled:       true,
		ShareMaxHits:       DefaultShareMaxHits,
		ShareTTLSec:        DefaultShareTTLSec,
		StorageMaxBytes:    DefaultStorageMaxBytes,
		ScreenshotTTLSec:   DefaultScreenshotTTLSec,
		ScreenshotMaxCount: DefaultScreenshotMaxCount,
	}
	if s.cfg != nil {
		if s.cfg.Limits.StorageMaxBytes > 0 {
			out.StorageMaxBytes = s.cfg.Limits.StorageMaxBytes
		}
		if !s.cfg.Files.ShareEnabled {
			out.ShareEnabled = false
		}
	}
	doc, err := s.st.ConfigDocGet(ctx, "settings")
	if err != nil || strings.TrimSpace(doc.BodyJSON) == "" {
		return out
	}
	var raw struct {
		ShareEnabled       *bool    `json:"share_enabled"`
		ShareMaxHits       *int     `json:"share_max_hits"`
		ShareTTLSec        *int64   `json:"share_ttl_sec"`
		StorageMaxBytes    *int64   `json:"storage_max_bytes"`
		ScreenshotTTLSec   *int64   `json:"screenshot_ttl_sec"`
		ScreenshotMaxCount *int     `json:"screenshot_max_count"`
		AllowedMime        []string `json:"allowed_mime"`
	}
	if json.Unmarshal([]byte(doc.BodyJSON), &raw) != nil {
		return out
	}
	if len(raw.AllowedMime) > 0 {
		out.AllowedMime = raw.AllowedMime
	}
	if raw.ShareEnabled != nil {
		out.ShareEnabled = *raw.ShareEnabled
	}
	if raw.ShareMaxHits != nil && *raw.ShareMaxHits >= 1 && *raw.ShareMaxHits <= 1000000 {
		out.ShareMaxHits = *raw.ShareMaxHits
	}
	if raw.ShareTTLSec != nil && *raw.ShareTTLSec >= 0 {
		out.ShareTTLSec = *raw.ShareTTLSec
	}
	if raw.StorageMaxBytes != nil && *raw.StorageMaxBytes >= 0 {
		out.StorageMaxBytes = *raw.StorageMaxBytes
	}
	if raw.ScreenshotTTLSec != nil && *raw.ScreenshotTTLSec >= 0 {
		out.ScreenshotTTLSec = *raw.ScreenshotTTLSec
	}
	if raw.ScreenshotMaxCount != nil && *raw.ScreenshotMaxCount >= 0 {
		out.ScreenshotMaxCount = *raw.ScreenshotMaxCount
	}
	return out
}

// uploadChunkLimit returns the per-part body limit from the config
// (limits.chunk_max_bytes) or DefaultUploadChunkBytes.
func (s *Service) uploadChunkLimit() int64 {
	if s.cfg != nil && s.cfg.Limits.ChunkMaxBytes > 0 && s.cfg.Limits.ChunkMaxBytes <= 1<<30 {
		return s.cfg.Limits.ChunkMaxBytes
	}
	return DefaultUploadChunkBytes
}

// withTx runs fn in one BEGIN IMMEDIATE domain transaction. Typed *errors.Error
// values returned by fn are passed through unchanged.
func (s *Service) withTx(ctx context.Context, fn func(tx *store.DomainTx) error) *errors.Error {
	if err := s.st.WithDomainTx(ctx, fn); err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return errors.New("SV_SYS902").WithDetail("files: storage transaction failed")
	}
	return nil
}

func errCode(code, detail string) *errors.Error {
	return errors.New(code).WithDetail(detail)
}

func internalErr(detail string) *errors.Error {
	return errors.New("SV_SYS902").WithDetail(detail)
}

// sha256Hex returns the lowercase hex SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// validSHA256Hex reports whether s is a 64-character lowercase hex digest.
func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func randHex(n int) (string, error) {
	if n <= 0 || n > 64 {
		return "", io.ErrShortBuffer
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// parentAndBase splits an absolute normalized path into its folder and file
// name. "/" and bare roots have no file name.
func parentAndBase(p string) (folder, name string, ok bool) {
	if p == "" || p == "/" || strings.HasSuffix(p, "/") {
		return "", "", false
	}
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return "", "", false
	}
	folder = p[:idx]
	if folder == "" {
		folder = "/"
	}
	name = p[idx+1:]
	if name == "" || name == "." || name == ".." {
		return "", "", false
	}
	return folder, name, true
}

// folderChain returns every ancestor folder path of folder, including folder
// itself, from the root down (e.g. /server/a/b -> /server, /server/a,
// /server/a/b).
func folderChain(folder string) []string {
	clean := path.Clean(folder)
	if clean == "/" || clean == "." {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	out := make([]string, 0, len(parts))
	cur := ""
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		cur += "/" + seg
		out = append(out, cur)
	}
	return out
}

func ptrInt64(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

// boundedInt converts a non-negative count to int without an unchecked
// narrowing conversion.
func boundedInt(v int64) int {
	if v < 0 {
		return 0
	}
	const maxInt = int(^uint(0) >> 1)
	if int64(maxInt) > 0 && v > int64(maxInt) {
		return maxInt
	}
	return int(v)
}
