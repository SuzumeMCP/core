package principals

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func newStore(t *testing.T) (*store.Store, *platform.FakeClock) {
	t.Helper()
	clock := platform.NewFakeClock(time.Unix(1767225600, 0))
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return st, clock
}

func TestEnsureInitialConsoleAdmin(t *testing.T) {
	st, clock := newStore(t)
	svc := NewService(st, clock)
	ctx := context.Background()

	admin, created, err := svc.EnsureInitialConsoleAdmin(ctx, "owner", "Primary Owner")
	if err != nil || !created {
		t.Fatalf("EnsureInitialConsoleAdmin = %+v created=%v err=%v", admin, created, err)
	}
	if !admin.IsConsoleAdmin || admin.Kind != "owner" || admin.Status != "active" || admin.Name != "owner" {
		t.Fatalf("admin = %+v", admin)
	}
	if !strings.HasPrefix(admin.ID, "owner_") || !platform.IsValidID(admin.ID) {
		t.Fatalf("admin id %q is not owner_+ULID", admin.ID)
	}
	// Second call returns the existing admin unchanged.
	again, created, err := svc.EnsureInitialConsoleAdmin(ctx, "another", "")
	if err != nil || created || again.ID != admin.ID {
		t.Fatalf("second Ensure = %+v created=%v err=%v", again, created, err)
	}
	// The id generator honours the clock.
	if ts, ok := platform.UnixMilli(admin.ID); !ok || ts.Unix() != clock.Now().Unix() {
		t.Fatalf("admin id timestamp = %v ok=%v, want clock time", ts, ok)
	}
}

func TestCreateGetFindListAndRejections(t *testing.T) {
	st, clock := newStore(t)
	svc := NewService(st, clock)
	ctx := context.Background()

	owner, err := svc.CreateConsoleAdmin(ctx, "owner", "Primary")
	if err != nil {
		t.Fatalf("CreateConsoleAdmin: %v", err)
	}
	ops, err := svc.CreateConsoleAdmin(ctx, "ops", "")
	if err != nil {
		t.Fatalf("CreateConsoleAdmin ops: %v", err)
	}
	if got, err := svc.GetConsoleAdmin(ctx, owner.ID); err != nil || got.Name != "owner" {
		t.Fatalf("GetConsoleAdmin = %+v, %v", got, err)
	}
	if got, err := svc.FindConsoleAdminByName(ctx, "ops"); err != nil || got.ID != ops.ID {
		t.Fatalf("FindConsoleAdminByName = %+v, %v", got, err)
	}
	admins, err := svc.ListConsoleAdmins(ctx)
	if err != nil || len(admins) != 2 {
		t.Fatalf("ListConsoleAdmins = %d, %v", len(admins), err)
	}
	if _, err := svc.FindConsoleAdminByName(ctx, "nobody"); !errors.Is(err, ErrNotConsoleAdmin) {
		t.Fatalf("unknown name error = %v, want ErrNotConsoleAdmin", err)
	}
	// Duplicate name is rejected by the unique index.
	if _, err := svc.CreateConsoleAdmin(ctx, "owner", ""); err == nil {
		t.Fatalf("duplicate name must fail")
	}
	// Invalid names.
	for _, bad := range []string{"", " padded", "with\nnewline", strings.Repeat("x", 65)} {
		if _, err := svc.CreateConsoleAdmin(ctx, bad, ""); err == nil {
			t.Errorf("CreateConsoleAdmin(%q) succeeded, want error", bad)
		}
	}
	// A non-admin principal is refused by GetConsoleAdmin / Find.
	now := clock.Now().Unix()
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: "ai_01JQZ0000000000000000000B", Kind: "ai", Name: "assistant", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal ai: %v", err)
	}
	if _, err := svc.GetConsoleAdmin(ctx, "ai_01JQZ0000000000000000000B"); !errors.Is(err, ErrNotConsoleAdmin) {
		t.Fatalf("GetConsoleAdmin(ai) error = %v, want ErrNotConsoleAdmin", err)
	}
	if _, err := svc.FindConsoleAdminByName(ctx, "assistant"); !errors.Is(err, ErrNotConsoleAdmin) {
		t.Fatalf("FindConsoleAdminByName(ai) error = %v, want ErrNotConsoleAdmin", err)
	}
}
