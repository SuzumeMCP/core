package store

import (
	"context"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

// TestDAVAppPasswordsMigration0010 verifies migration 0010_dav_app_passwords:
// the tokens table accepts the dedicated 'dav' audience and a label column,
// existing rows (including a self-referencing parent_token_id) survive the
// table rebuild, and the CHECK constraint still rejects unknown audiences.
func TestDAVAppPasswordsMigration0010(t *testing.T) {
	ctx := context.Background()

	// Fresh database: latest (v14) with the label column and the extended audience.
	st := openMigratedStore(t)
	if got := schemaVersion(t, st); got != 15 {
		t.Fatalf("fresh schema version = %d, want 15", got)
	}
	now := int64(1700000000)
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('owner_1', 'owner', 'owner', 'active', ?, ?)`,
		now, now); err != nil {
		t.Fatalf("seed principal: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO tokens (id, token_hash, token_type, principal_id, audience, scope, issued_at, expires_at, label)
		 VALUES ('tok_dav_1', 'hash_dav_1', 'static_bearer', 'owner_1', 'dav', 'dav.read', ?, ?, 'laptop')`,
		now, now+3600); err != nil {
		t.Fatalf("insert dav token: %v", err)
	}
	tok, err := st.GetTokenByHash(ctx, "hash_dav_1")
	if err != nil {
		t.Fatalf("GetTokenByHash: %v", err)
	}
	if tok.Audience != "dav" || tok.Scope != "dav.read" || tok.Label != "laptop" || tok.TokenType != TokenTypeStaticBearer {
		t.Fatalf("dav token = %+v", tok)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO tokens (id, token_hash, token_type, principal_id, audience, scope, issued_at, expires_at)
		 VALUES ('tok_bad', 'hash_bad', 'static_bearer', 'owner_1', 'other', '', ?, ?)`, now, now+3600); err == nil {
		t.Fatalf("audience CHECK accepted an unknown audience after 0010")
	}

	// Upgrade path: apply 0001..0009, insert a token family with an access
	// token and a child refresh token, then migrate to 0010.
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st2, err := Open(t.TempDir(), Options{Clock: clock})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	list := mustEmbedded(t)
	if len(list) < 12 {
		t.Fatalf("embedded migrations = %d, want at least 12", len(list))
	}
	if res, err := st2.MigrateWith(ctx, list[:9]); err != nil || res.CurrentVersion != 9 {
		t.Fatalf("migrate to v9: %+v %v", res, err)
	}
	seed := []string{
		`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('owner_2', 'owner', 'owner2', 'active', 1, 1)`,
		`INSERT INTO token_families (family_id, principal_id, audience, created_at, absolute_expires_at) VALUES ('fam_1', 'owner_2', 'api', 1, 9999999999)`,
		`INSERT INTO tokens (id, token_hash, token_type, family_id, principal_id, audience, scope, issued_at, expires_at)
		 VALUES ('tok_parent', 'hash_parent', 'access', 'fam_1', 'owner_2', 'api', 'files', 1, 9999999999)`,
		`INSERT INTO tokens (id, token_hash, token_type, family_id, parent_token_id, principal_id, audience, scope, issued_at, expires_at)
		 VALUES ('tok_child', 'hash_child', 'refresh', 'fam_1', 'tok_parent', 'owner_2', 'api', 'files', 1, 9999999999)`,
	}
	for _, q := range seed {
		if _, err := st2.write.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed v9: %v", err)
		}
	}
	res, err := st2.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade to v10: %v", err)
	}
	if res.PreviousVersion != 9 || res.CurrentVersion != 15 || len(res.Applied) != 6 || res.Applied[0].Name != "dav_app_passwords" {
		t.Fatalf("upgrade result = %+v", res)
	}
	child, err := st2.GetToken(ctx, "tok_child")
	if err != nil {
		t.Fatalf("child token after rebuild: %v", err)
	}
	if child.ParentTokenID != "tok_parent" || child.Audience != "api" || child.Label != "" {
		t.Fatalf("child token changed by rebuild: %+v", child)
	}
	parent, err := st2.GetToken(ctx, "tok_parent")
	if err != nil || parent.FamilyID != "fam_1" || parent.Scope != "files" {
		t.Fatalf("parent token after rebuild = %+v (%v)", parent, err)
	}
	// The rebuilt table accepts the dav audience.
	if _, err := st2.write.ExecContext(ctx,
		`INSERT INTO tokens (id, token_hash, token_type, principal_id, audience, scope, issued_at, expires_at, label)
		 VALUES ('tok_dav_2', 'hash_dav_2', 'static_bearer', 'owner_2', 'dav', 'dav.read', 1, 9999999999, 'phone')`); err != nil {
		t.Fatalf("insert dav token after upgrade: %v", err)
	}
	for _, idx := range []string{"ix_tokens_family", "ix_tokens_principal", "ix_tokens_expires"} {
		var name string
		if err := st2.read.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil || name != idx {
			t.Fatalf("index %s missing after rebuild: %v", idx, err)
		}
	}
}
