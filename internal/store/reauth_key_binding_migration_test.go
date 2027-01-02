package store

import (
	"context"
	"strings"
	"testing"
)

// TestReauthKeyBindingMigration0014 covers PR-S3's
// 0014_reauth_key_binding.sql:
//   - reauth_tokens gains key_id and session_id becomes nullable;
//   - the exclusive CHECK ((session_id IS NOT NULL AND key_id IS NULL) OR
//     (session_id IS NULL AND key_id IS NOT NULL)) is enforced;
//   - existing Cookie-session rows survive the table rebuild unchanged and
//     ix_reauth_lookup is recreated;
//   - a device-key-bound token round-trips through CreateReauthToken /
//     GetReauthTokenByHash with SessionID empty and KeyID set.
func TestReauthKeyBindingMigration0014(t *testing.T) {
	ctx := context.Background()
	list := mustEmbedded(t)
	if len(list) < 14 {
		t.Fatalf("embedded migrations = %d, want at least 14", len(list))
	}
	m := list[13]
	if m.Version != 14 || m.Name != "reauth_key_binding" {
		t.Fatalf("14th migration = v%d %q, want v14 reauth_key_binding", m.Version, m.Name)
	}
	for _, want := range []string{"key_id", "CHECK ((session_id IS NOT NULL AND key_id IS NULL)", "ix_reauth_lookup"} {
		if !strings.Contains(m.SQL, want) {
			t.Errorf("0014_reauth_key_binding.sql is missing %q", want)
		}
	}

	// Upgrade path: a v13 database with an existing Cookie-bound reauth token.
	st := openMigratedStore(t)
	if got := schemaVersion(t, st); got != 15 {
		t.Fatalf("fresh schema version = %d, want 15", got)
	}
	hasKeyID := false
	rows, err := st.read.Query(`PRAGMA table_info(reauth_tokens)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info: %v", err)
	}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		if name == "key_id" {
			hasKeyID = true
		}
	}
	rows.Close()
	if !hasKeyID {
		t.Fatalf("reauth_tokens.key_id is missing after 0014")
	}

	// The v13 -> v14 upgrade preserves an existing session-bound token row.
	st2, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st2.Close()
	if res, err := st2.MigrateWith(ctx, list[:13]); err != nil || res.CurrentVersion != 13 {
		t.Fatalf("migrate to v13: res=%+v err=%v", res, err)
	}
	now := int64(1700000900)
	for _, q := range []string{
		`INSERT INTO principals (id, kind, name, status, is_console_admin, created_at, updated_at)
		 VALUES ('owner_p1', 'owner', 'owner', 'active', 1, 1, 1)`,
		`INSERT INTO console_sessions (id, session_hash, admin_principal_id, auth_method, ua_hash, initial_ip_hash,
		   created_at, last_seen_at, idle_expires_at, max_expires_at)
		 VALUES ('cs_old', 'sess_hash', 'owner_p1', 'cookie_totp', 'ua', 'ip', 1, 1, 9999999999, 9999999999)`,
		`INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, session_id, action_scope, mode, target_id, created_at, expires_at)
		 VALUES ('rea_old', 'tok_hash', 'owner_p1', 'cs_old', 'keys.manage', 'single_use', 'new', 1, 9999999999)`,
	} {
		if _, err := st2.write.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed v13: %v", err)
		}
	}
	res, err := st2.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade to latest: %v", err)
	}
	if res.PreviousVersion != 13 || res.CurrentVersion != 15 || len(res.Applied) != 2 || res.Applied[0].Name != "reauth_key_binding" || res.Applied[1].Name != "node_keys_jkt" {
		t.Fatalf("upgrade result = %+v", res)
	}
	old, err := st2.GetReauthTokenByHash(ctx, "tok_hash")
	if err != nil {
		t.Fatalf("GetReauthTokenByHash(old): %v", err)
	}
	if old.ID != "rea_old" || old.SessionID != "cs_old" || old.KeyID != "" || old.TargetID != "new" || old.ActionScope != "keys.manage" {
		t.Fatalf("old reauth token changed by rebuild: %+v", old)
	}

	// Constraints: both set or neither set are rejected; key_id alone is accepted.
	expectConstraint := func(name, query string, args ...any) {
		t.Helper()
		_, err := st2.write.ExecContext(ctx, query, args...)
		if !IsKind(convertError("exec", err), KindConstraint) {
			t.Errorf("%s error = %v, want KindConstraint", name, err)
		}
	}
	expectConstraint("both session_id and key_id",
		`INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, session_id, key_id, action_scope, mode, created_at, expires_at)
		 VALUES ('rea_both', 'h_both', 'owner_p1', 'cs_old', 'sha256:aa', 'keys.manage', 'scope_reusable', ?, ?)`, now, now+300)
	expectConstraint("neither session_id nor key_id",
		`INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, action_scope, mode, created_at, expires_at)
		 VALUES ('rea_none', 'h_none', 'owner_p1', 'keys.manage', 'scope_reusable', ?, ?)`, now, now+300)
	expectConstraint("unknown session_id",
		`INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, session_id, action_scope, mode, created_at, expires_at)
		 VALUES ('rea_bad_sess', 'h_bad_sess', 'owner_p1', 'cs_missing', 'keys.manage', 'scope_reusable', ?, ?)`, now, now+300)

	if err := st2.CreateReauthToken(ctx, ReauthToken{
		ID: "rea_key", TokenHash: "h_key", AdminPrincipalID: "owner_p1", KeyID: "sha256:devkey",
		ActionScope: "keys.manage", Mode: "single_use", TargetID: "new", CreatedAt: now, ExpiresAt: now + 300,
	}); err != nil {
		t.Fatalf("CreateReauthToken(key_id): %v", err)
	}
	rt, err := st2.GetReauthTokenByHash(ctx, "h_key")
	if err != nil {
		t.Fatalf("GetReauthTokenByHash(key_id): %v", err)
	}
	if rt.SessionID != "" || rt.KeyID != "sha256:devkey" || rt.TargetID != "new" {
		t.Fatalf("device-key reauth token = %+v", rt)
	}
	// ix_reauth_lookup must exist again after the rebuild.
	var idx int
	if err := st2.read.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'ix_reauth_lookup'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("ix_reauth_lookup after 0014 = %d (%v), want 1", idx, err)
	}
}
