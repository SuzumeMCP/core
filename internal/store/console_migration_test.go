package store

import (
	"context"
	stderrors "errors"
	"strings"
	"testing"
)

// TestConsoleMigration0003Schema checks that 0003_console_auth.sql carries
// every table and index required by docs/suzumemcp-server-implementation-plan.md
// §2.3.3.
func TestConsoleMigration0003Schema(t *testing.T) {
	list := mustEmbedded(t)
	if len(list) < 3 {
		t.Fatalf("embedded migrations = %d, want at least 3", len(list))
	}
	m := list[2]
	if m.Version != 3 || m.Name != "console_auth" {
		t.Fatalf("third migration = v%d %q, want v3 console_auth", m.Version, m.Name)
	}
	for _, want := range []string{
		"CREATE TABLE webauthn_credentials",
		"CREATE TABLE totp_credentials",
		"CREATE TABLE device_keys",
		"CREATE TABLE console_sessions",
		"CREATE TABLE console_challenges",
		"CREATE TABLE reauth_tokens",
		"CREATE INDEX ix_reauth_lookup",
		"CHECK (mode != 'single_use' OR target_id IS NOT NULL)",
	} {
		if !strings.Contains(m.SQL, want) {
			t.Errorf("0003_console_auth.sql is missing %q", want)
		}
	}
	// principal_grants belongs to PR-11 (0005) and must not be created here.
	if strings.Contains(m.SQL, "CREATE TABLE principal_grants") {
		t.Errorf("0003_console_auth.sql must not create principal_grants (PR-11)")
	}
}

// TestConsoleMigrationAppliesAndIsIdempotent applies 0003 to an empty
// database, checks every console table exists, checks the principals table
// already has every §2.3.3 column (no ALTER needed), and re-runs Migrate with
// no change.
func TestConsoleMigrationAppliesAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	st := openMigratedStore(t)

	res, err := st.Migrate(ctx)
	if err != nil || len(res.Applied) != 0 {
		t.Fatalf("second Migrate = %+v, %v; want no-op", res, err)
	}
	for _, table := range []string{
		"webauthn_credentials", "totp_credentials", "device_keys",
		"console_sessions", "console_challenges", "reauth_tokens",
	} {
		if !tableExists(t, st, table) {
			t.Errorf("table %q was not created by 0003_console_auth.sql", table)
		}
	}
	wantCols := map[string]bool{
		"id": false, "kind": false, "name": false, "display_name": false, "status": false,
		"is_console_admin": false, "wake_policy": false, "notify_json": false,
		"wake_config_json": false, "created_at": false, "updated_at": false, "disabled_at": false,
	}
	rows, err := st.read.Query(`PRAGMA table_info(principals)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		if _, ok := wantCols[name]; ok {
			wantCols[name] = true
		}
	}
	for col, found := range wantCols {
		if !found {
			t.Errorf("principals.%s is missing (§2.3.3 expects it)", col)
		}
	}
}

// TestConsoleSchemaConstraints proves the CHECK, UNIQUE and FOREIGN KEY
// constraints of 0003_console_auth.sql are enforced by SQLite.
func TestConsoleSchemaConstraints(t *testing.T) {
	ctx := context.Background()
	st := openMigratedStore(t)
	now := int64(1700000000)
	if err := st.CreatePrincipal(ctx, Principal{
		ID: "owner_01JQZ0000000000000000000A", Kind: "owner", Name: "owner",
		Status: "active", IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	const pid = "owner_01JQZ0000000000000000000A"

	expectConstraint := func(name, query string, args ...any) {
		t.Helper()
		_, err := st.write.ExecContext(ctx, query, args...)
		if !IsKind(convertError("exec", err), KindConstraint) {
			t.Errorf("%s error = %v, want KindConstraint", name, err)
		}
	}

	expectConstraint("webauthn status",
		`INSERT INTO webauthn_credentials (id, admin_principal_id, credential_id, public_key, status, created_at)
		 VALUES ('wac_x', ?, X'01', X'02', 'bogus', ?)`, pid, now)
	expectConstraint("webauthn unknown principal",
		`INSERT INTO webauthn_credentials (id, admin_principal_id, credential_id, public_key, created_at)
		 VALUES ('wac_y', 'owner_missing', X'02', X'02', ?)`, now)
	expectConstraint("totp algorithm",
		`INSERT INTO totp_credentials (id, admin_principal_id, secret_enc, algorithm, created_at)
		 VALUES ('totp_x', ?, X'01', 'SHA256', ?)`, pid, now)
	expectConstraint("totp digits",
		`INSERT INTO totp_credentials (id, admin_principal_id, secret_enc, digits, created_at)
		 VALUES ('totp_y', ?, X'01', 8, ?)`, pid, now)
	expectConstraint("totp period",
		`INSERT INTO totp_credentials (id, admin_principal_id, secret_enc, period, created_at)
		 VALUES ('totp_z', ?, X'01', 60, ?)`, pid, now)
	expectConstraint("device key alg ed25519",
		`INSERT INTO device_keys (id, admin_principal_id, key_id, jkt, alg, public_key, created_at)
		 VALUES ('dk_x', ?, 'sha256:aa', 'jkt_x', 'ed25519', X'01', ?)`, pid, now)
	expectConstraint("session auth method password",
		`INSERT INTO console_sessions (id, session_hash, admin_principal_id, auth_method, ua_hash, initial_ip_hash, created_at, last_seen_at, idle_expires_at, max_expires_at)
		 VALUES ('cs_x', 'h_x', ?, 'password', 'u', 'i', ?, ?, ?, ?)`, pid, now, now, now, now)
	expectConstraint("challenge purpose",
		`INSERT INTO console_challenges (id, challenge_hash, purpose, created_at, expires_at)
		 VALUES ('chl_x', 'h_c', 'password_reset', ?, ?)`, now, now+300)
	expectConstraint("reauth single_use without target",
		`INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, session_id, action_scope, mode, created_at, expires_at)
		 VALUES ('rea_x', 'h_r', ?, 'cs_missing', 'oauth.decide', 'single_use', ?, ?)`, pid, now, now+300)
	expectConstraint("reauth mode",
		`INSERT INTO reauth_tokens (id, token_hash, admin_principal_id, session_id, action_scope, mode, created_at, expires_at)
		 VALUES ('rea_y', 'h_r2', ?, 'cs_missing', 'oauth.decide', 'forever', ?, ?)`, pid, now, now+300)

	// Valid rows are accepted, and the UNIQUE constraints hold.
	if err := st.CreateTotpCredential(ctx, TotpCredential{
		ID: "totp_ok", AdminPrincipalID: pid, SecretEnc: []byte{1, 2, 3}, Status: "active", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateTotpCredential: %v", err)
	}
	if err := st.CreateConsoleSession(ctx, ConsoleSession{
		ID: "cs_ok", SessionHash: "h_ok", AdminPrincipalID: pid, AuthMethod: "cookie_totp",
		CSRFTokenHash: "c", UAHash: "u", InitialIPHash: "i",
		CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now + 43200, MaxExpiresAt: now + 86400,
	}); err != nil {
		t.Fatalf("CreateConsoleSession: %v", err)
	}
	if err := st.CreateReauthToken(ctx, ReauthToken{
		ID: "rea_ok", TokenHash: "h_rea", AdminPrincipalID: pid, SessionID: "cs_ok",
		ActionScope: "oauth.decide", Mode: "single_use", TargetID: "req_1", CreatedAt: now, ExpiresAt: now + 300,
	}); err != nil {
		t.Fatalf("CreateReauthToken: %v", err)
	}
	// Duplicate token_hash is rejected.
	if err := st.CreateReauthToken(ctx, ReauthToken{
		ID: "rea_dup", TokenHash: "h_rea", AdminPrincipalID: pid, SessionID: "cs_ok",
		ActionScope: "oauth.decide", Mode: "single_use", TargetID: "req_2", CreatedAt: now, ExpiresAt: now + 300,
	}); !IsKind(err, KindConstraint) {
		t.Errorf("duplicate reauth token_hash error = %v, want KindConstraint", err)
	}

	// Last credential protection at the store level.
	if err := st.DisableCredential(ctx, pid, "totp_ok"); !stderrors.Is(err, ErrLastCredential) {
		t.Errorf("DisableCredential(last) error = %v, want ErrLastCredential", err)
	}
	if err := st.DeleteCredential(ctx, pid, "totp_ok"); !stderrors.Is(err, ErrLastCredential) {
		t.Errorf("DeleteCredential(last) error = %v, want ErrLastCredential", err)
	}
	if err := st.DeleteCredential(ctx, pid, "totp_missing"); !IsKind(err, KindNotFound) {
		t.Errorf("DeleteCredential(unknown) error = %v, want KindNotFound", err)
	}
}
