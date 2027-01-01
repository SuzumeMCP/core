package board

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Options configures New.
type Options struct {
	Store *store.Store
	Clock platform.Clock
	// IDGen overrides the ULID generator (tests).
	IDGen *platform.Generator
	// Events is the event registry; every board.updated / mail.received /
	// schema.changed event is appended through it in the same transaction.
	Events *events.Service
	// Authz is the single authorization engine (nil builds one on Store/Clock).
	Authz *authz.Engine
	// Logger is the redacted operational logger (may be nil).
	Logger *slog.Logger
	// BlobDir overrides the CAS blob directory (default
	// <data_dir>/data/blobs, shared with the files package).
	BlobDir string
}

// Service is the PR-14 Board domain service. It is safe for concurrent use;
// every write runs in one store.WithDomainTx (BEGIN IMMEDIATE) transaction.
type Service struct {
	st    *store.Store
	clock platform.Clock
	gen   *platform.Generator
	ev    *events.Service
	az    *authz.Engine
	log   *slog.Logger

	blobDir string

	schemaMu      sync.RWMutex
	schemaVersion string
}

// New validates opts and builds the board service.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("CO_CFG101").WithDetail("board: store is required")
	}
	if opts.Events == nil {
		return nil, errors.New("CO_CFG101").WithDetail("board: events service is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	gen := opts.IDGen
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	eng := opts.Authz
	if eng == nil {
		eng = authz.New(opts.Store, clock)
	}
	blobDir := strings.TrimSpace(opts.BlobDir)
	if blobDir == "" {
		blobDir = filepath.Join(opts.Store.DataDir(), "data", "blobs")
	}
	return &Service{
		st:            opts.Store,
		clock:         clock,
		gen:           gen,
		ev:            opts.Events,
		az:            eng,
		log:           opts.Logger,
		blobDir:       blobDir,
		schemaVersion: DefaultSchemaVersion,
	}, nil
}

func (s *Service) nowUnix() int64 { return s.clock.Now().Unix() }

// SchemaName returns the fixed board schema name.
func (s *Service) SchemaName() string { return SchemaName }

// SchemaVersion returns the cached current Board schema version.
func (s *Service) SchemaVersion() string {
	s.schemaMu.RLock()
	defer s.schemaMu.RUnlock()
	if s.schemaVersion == "" {
		return DefaultSchemaVersion
	}
	return s.schemaVersion
}

func (s *Service) setSchemaVersion(v string) {
	s.schemaMu.Lock()
	s.schemaVersion = v
	s.schemaMu.Unlock()
}

func errCode(code, detail string) *errors.Error { return errors.New(code).WithDetail(detail) }

func internalErr(detail string) *errors.Error { return errors.New("SV_SYS902").WithDetail(detail) }

func payloadTooLarge(detail string) *errors.Error { return errors.New("BO_REQ501").WithDetail(detail) }

func resourceNotFound() *errors.Error { return errors.New("BO_RES301") }

func boardDenied() *errors.Error { return errors.New("BO_AUT201") }

// checkText validates a caller-supplied text field: valid UTF-8, no NUL, and
// at most maxBytes bytes (BO_REQ501 when the size limit is exceeded).
func checkText(name, v string, maxBytes int, required bool) *errors.Error {
	if required && strings.TrimSpace(v) == "" {
		return errCode("SV_REQ102", name+" is required")
	}
	if strings.ContainsRune(v, 0) || !utf8.ValidString(v) {
		return errCode("SV_REQ102", name+" must be valid UTF-8 without NUL")
	}
	if len(v) > maxBytes {
		return errCode("BO_REQ501", name+" exceeds the size limit")
	}
	return nil
}

func validThreadID(id string) bool {
	return platform.ValidateID(platform.PrefixThread, id) == nil
}

func validPostID(id string) bool {
	return platform.ValidateID(platform.PrefixPost, id) == nil
}

func validMailID(id string) bool {
	return platform.ValidateID(platform.PrefixMail, id) == nil
}

func validAttachmentID(id string) bool {
	return platform.ValidateID(platform.PrefixAttachment, id) == nil
}

func isUniqueViolation(err error) bool {
	return store.IsKind(err, store.KindConstraint)
}

// rateLimit increments the fixed-window counter bucket and refuses with
// 429 BO_SYS501 once the count exceeds limit in the window.
func rateLimit(ctx context.Context, tx *store.DomainTx, bucket string, limit int, now int64) *errors.Error {
	windowStart := (now / RateWindowSec) * RateWindowSec
	var count int64
	if _, err := tx.QueryRow(ctx, sqlRateIncrement, []any{bucket, windowStart}, &count); err != nil {
		return internalErr("rate counter update failed")
	}
	if count > int64(limit) {
		return errors.New("BO_SYS501").WithDetail("post/send rate limit exceeded")
	}
	return nil
}

// blobRoot opens the shared CAS blob directory.
func (s *Service) blobRoot() (*os.Root, error) {
	if err := os.MkdirAll(s.blobDir, 0o750); err != nil {
		return nil, err
	}
	return os.OpenRoot(s.blobDir)
}

// ClampLimit resolves a list limit: 0 means DefaultListLimit, anything above
// MaxListLimit is rejected.
func ClampLimit(limit int) (int, *errors.Error) {
	if limit == 0 {
		return DefaultListLimit, nil
	}
	if limit < 1 || limit > MaxListLimit {
		return 0, errCode("SV_REQ102", "limit must be an integer 1..200")
	}
	return limit, nil
}
