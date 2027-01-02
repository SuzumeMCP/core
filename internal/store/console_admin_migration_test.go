package store

import (
	"context"
	"testing"
)

// TestConsoleAdminMigration0004Schema checks that 0004_console_oauth_admin.sql
// creates principal_grants with the §2.3.5 columns and that the migration is
// applied once (version 4).
func TestConsoleAdminMigration0004Schema(t *testing.T) {
	list := mustEmbedded(t)
	if len(list) < 4 {
		t.Fatalf("embedded migrations = %d, want at least 4", len(list))
	}
	m := list[3]
	if m.Version != 4 || m.Name != "console_oauth_admin" {
		t.Fatalf("fourth migration = v%d %q, want v4 console_oauth_admin", m.Version, m.Name)
	}
	st := openMigratedStore(t)
	// After PR-S3 the latest embedded schema version is 14
	// (0014_reauth_key_binding); 0004 must still be applied as version 4.
	if got := schemaVersion(t, st); got != 14 {
		t.Fatalf("schema version = %d, want 14", got)
	}
	wantCols := []string{"principal_id", "version", "etag", "rules_json", "updated_at", "updated_by"}
	rows, err := st.read.Query(`PRAGMA table_info(principal_grants)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info(principal_grants): %v", err)
	}
	defer rows.Close()
	got := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		got[name] = true
	}
	for _, c := range wantCols {
		if !got[c] {
			t.Errorf("principal_grants.%s is missing", c)
		}
	}
}

// TestPrincipalGrantsOptimisticLockAtStoreLevel proves the ETag versioning of
// PutPrincipalGrants (missing row is ETag "1", each write increments the
// version and a stale ETag changes nothing).
func TestPrincipalGrantsOptimisticLockAtStoreLevel(t *testing.T) {
	ctx := context.Background()
	st := openMigratedStore(t)
	now := int64(1700000000)
	if err := st.CreatePrincipal(ctx, Principal{ID: "ai_lock", Kind: "ai", Name: "lock", Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	g, changed, err := st.PutPrincipalGrants(ctx, PrincipalGrants{
		PrincipalID: "ai_lock", RulesJSON: "[]", UpdatedAt: now, UpdatedBy: "owner_1",
	}, `"1"`)
	if err != nil || !changed || g.Version != 2 || g.ETag != `"2"` {
		t.Fatalf("first PutPrincipalGrants = %+v changed=%v err=%v", g, changed, err)
	}
	// stale ETag "1" changes nothing
	g, changed, err = st.PutPrincipalGrants(ctx, PrincipalGrants{
		PrincipalID: "ai_lock", RulesJSON: `[{"effect":"allow"}]`, UpdatedAt: now + 1,
	}, `"1"`)
	if err != nil || changed || g.ETag != `"2"` {
		t.Fatalf("stale PutPrincipalGrants = %+v changed=%v err=%v", g, changed, err)
	}
	// current ETag "2" advances to "3"
	g, changed, err = st.PutPrincipalGrants(ctx, PrincipalGrants{
		PrincipalID: "ai_lock", RulesJSON: `[{"effect":"deny"}]`, UpdatedAt: now + 2,
	}, `"2"`)
	if err != nil || !changed || g.Version != 3 || g.ETag != `"3"` {
		t.Fatalf("second PutPrincipalGrants = %+v changed=%v err=%v", g, changed, err)
	}
}
