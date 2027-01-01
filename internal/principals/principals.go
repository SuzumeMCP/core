// Package principals is the L2 domain for principals (owner, ai, node).
//
// PR-07 implements only the minimal Console administrator principal
// management needed by Console authentication: creating the first owner
// principal flagged is_console_admin, looking an administrator up by id or
// name, and listing them. The full principal CRUD, tokens, sessions and
// revoke-all API land with the Console management API in later PRs.
//
// Dependencies: store (L1), platform (L0).
package principals

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// ErrNotConsoleAdmin means the principal exists but is not an active Console
// administrator (or does not exist at all when looked up by name).
var ErrNotConsoleAdmin = errors.New("principals: not an active console administrator")

// maxNameBytes matches the principals name bound used across the server.
const maxNameBytes = 64

// Admin is a Console administrator principal.
type Admin struct {
	ID             string
	Kind           string
	Name           string
	DisplayName    string
	Status         string
	IsConsoleAdmin bool
	CreatedAt      int64
	UpdatedAt      int64
}

// Service manages Console administrator principals.
type Service struct {
	st    *store.Store
	clock platform.Clock
	ids   *platform.Generator
}

// NewService returns a principals Service. A nil clock means platform.RealClock.
func NewService(st *store.Store, clock platform.Clock) *Service {
	if clock == nil {
		clock = platform.RealClock{}
	}
	return &Service{st: st, clock: clock, ids: platform.NewGenerator(clock)}
}

func adminFromStore(p store.Principal) Admin {
	return Admin{
		ID: p.ID, Kind: p.Kind, Name: p.Name, DisplayName: p.DisplayName,
		Status: p.Status, IsConsoleAdmin: p.IsConsoleAdmin,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
}

func validateAdminName(name string) error {
	if strings.TrimSpace(name) == "" || strings.TrimSpace(name) != name {
		return fmt.Errorf("principals: name must be non-empty without surrounding whitespace")
	}
	if len(name) > maxNameBytes {
		return fmt.Errorf("principals: name is longer than %d bytes", maxNameBytes)
	}
	if !utf8.ValidString(name) {
		return fmt.Errorf("principals: name is not valid UTF-8")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("principals: name contains a control character")
		}
	}
	return nil
}

// CreateConsoleAdmin creates an owner principal flagged as Console
// administrator.
func (s *Service) CreateConsoleAdmin(ctx context.Context, name, displayName string) (Admin, error) {
	if err := validateAdminName(name); err != nil {
		return Admin{}, err
	}
	if len(displayName) > 128 || strings.ContainsRune(displayName, 0) {
		return Admin{}, fmt.Errorf("principals: display name is invalid")
	}
	id, err := s.ids.New(platform.PrefixOwner)
	if err != nil {
		return Admin{}, err
	}
	now := s.clock.Now().Unix()
	p := store.Principal{
		ID: id, Kind: "owner", Name: name, DisplayName: displayName,
		Status: "active", IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.st.CreatePrincipal(ctx, p); err != nil {
		return Admin{}, err
	}
	return adminFromStore(p), nil
}

// EnsureInitialConsoleAdmin makes sure at least one Console administrator
// exists: when one already exists it is returned unchanged with created=false;
// otherwise a new owner administrator named name is created (created=true).
func (s *Service) EnsureInitialConsoleAdmin(ctx context.Context, name, displayName string) (Admin, bool, error) {
	admins, err := s.st.ListConsoleAdmins(ctx)
	if err != nil {
		return Admin{}, false, err
	}
	if len(admins) > 0 {
		return adminFromStore(admins[0]), false, nil
	}
	created, cerr := s.CreateConsoleAdmin(ctx, name, displayName)
	if cerr != nil {
		return Admin{}, false, cerr
	}
	return created, true, nil
}

// GetConsoleAdmin returns the active Console administrator with id, or
// ErrNotConsoleAdmin when the principal is missing, disabled or not an admin.
func (s *Service) GetConsoleAdmin(ctx context.Context, id string) (Admin, error) {
	p, err := s.st.GetPrincipal(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return Admin{}, ErrNotConsoleAdmin
		}
		return Admin{}, err
	}
	if !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		return Admin{}, ErrNotConsoleAdmin
	}
	return adminFromStore(p), nil
}

// FindConsoleAdminByName returns the active Console administrator with the
// given name, or ErrNotConsoleAdmin.
func (s *Service) FindConsoleAdminByName(ctx context.Context, name string) (Admin, error) {
	p, err := s.st.GetPrincipalByName(ctx, name)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return Admin{}, ErrNotConsoleAdmin
		}
		return Admin{}, err
	}
	if !p.IsConsoleAdmin || p.Status != "active" || p.Kind != "owner" {
		return Admin{}, ErrNotConsoleAdmin
	}
	return adminFromStore(p), nil
}

// ListConsoleAdmins returns every Console administrator principal.
func (s *Service) ListConsoleAdmins(ctx context.Context) ([]Admin, error) {
	rows, err := s.st.ListConsoleAdmins(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Admin, 0, len(rows))
	for _, p := range rows {
		out = append(out, adminFromStore(p))
	}
	return out, nil
}

// clockNow is a small helper for tests to assert timestamps.
func (s *Service) clockNow() time.Time { return s.clock.Now() }
