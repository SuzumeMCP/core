package store

import (
	"context"
	"strings"
	"testing"
)

// TestOAuthMigration0002Schema checks that 0002_oauth.sql carries every table
// and index required by docs/suzumemcp-server-implementation-plan.md §2.3.2.
func TestOAuthMigration0002Schema(t *testing.T) {
	list := mustEmbedded(t)
	if len(list) < 2 {
		t.Fatalf("embedded migrations = %d, want at least 2", len(list))
	}
	m := list[1]
	if m.Version != 2 || m.Name != "oauth" {
		t.Fatalf("second migration = v%d %q, want v2 oauth", m.Version, m.Name)
	}
	for _, want := range []string{
		"CREATE TABLE oauth_clients",
		"CREATE TABLE oauth_authorize_requests",
		"CREATE TABLE oauth_auth_codes",
		"CREATE TABLE token_families",
		"CREATE TABLE tokens",
		"CREATE TABLE nonces",
		"CREATE TABLE dpop_nonces",
		"CREATE TABLE auth_failures",
		"CREATE TABLE cimd_cache",
		"CREATE INDEX ix_oauth_clients_status",
		"CREATE INDEX ix_oar_expires",
		"CREATE INDEX ix_oar_wait",
		"CREATE INDEX ix_oar_status",
		"CREATE INDEX ix_tokens_family",
		"CREATE INDEX ix_tokens_principal",
		"CREATE INDEX ix_tokens_expires",
		"CREATE INDEX ix_nonces_expires",
	} {
		if !strings.Contains(m.SQL, want) {
			t.Errorf("0002_oauth.sql is missing %q", want)
		}
	}
}

// TestOAuthMigrationUpgradeFromV1 covers the previous-version fixture: a v1
// database upgrades in place to the latest embedded schema, keeps its data,
// creates every OAuth table, and a second run is a no-op.
func TestOAuthMigrationUpgradeFromV1(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	v1 := mustEmbedded(t)[0]

	st, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if res, err := st.MigrateWith(ctx, []Migration{v1}); err != nil || res.CurrentVersion != 1 {
		t.Fatalf("MigrateWith(v1): res=%+v err=%v", res, err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_state (key, value, updated_at) VALUES ('instance_id','inst_keep',1)`); err != nil {
		t.Fatalf("seed server_state: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	st2, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	res, err := st2.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if res.PreviousVersion != 1 || res.CurrentVersion != 15 {
		t.Errorf("versions = %d -> %d, want 1 -> 15", res.PreviousVersion, res.CurrentVersion)
	}
	if len(res.Applied) != 14 || res.Applied[0].Version != 2 || res.Applied[0].Name != "oauth" ||
		res.Applied[1].Version != 3 || res.Applied[1].Name != "console_auth" ||
		res.Applied[2].Version != 4 || res.Applied[2].Name != "console_oauth_admin" ||
		res.Applied[3].Version != 5 || res.Applied[3].Name != "snp_nodes" ||
		res.Applied[4].Version != 6 || res.Applied[4].Name != "authz_manifest" ||
		res.Applied[5].Version != 7 || res.Applied[5].Name != "jobs" ||
		res.Applied[6].Version != 8 || res.Applied[6].Name != "files" ||
		res.Applied[7].Version != 9 || res.Applied[7].Name != "board_events" ||
		res.Applied[8].Version != 10 || res.Applied[8].Name != "dav_app_passwords" ||
		res.Applied[9].Version != 11 || res.Applied[9].Name != "mcp_idempotency" ||
		res.Applied[10].Version != 12 || res.Applied[10].Name != "snp_server_p256_key" ||
		res.Applied[11].Version != 13 || res.Applied[11].Name != "e0_spec_align" ||
		res.Applied[12].Version != 14 || res.Applied[12].Name != "reauth_key_binding" ||
		res.Applied[13].Version != 15 || res.Applied[13].Name != "node_keys_jkt" {
		t.Errorf("applied = %+v, want v2..v15 (oauth, console_auth, console_oauth_admin, snp_nodes, authz_manifest, jobs, files, board_events, dav_app_passwords, mcp_idempotency, snp_server_p256_key, e0_spec_align, reauth_key_binding, node_keys_jkt)", res.Applied)
	}
	if res.BackupPath == "" {
		t.Errorf("upgrade of an existing database must write a pre-migration backup")
	}
	for _, table := range []string{
		"oauth_clients", "oauth_authorize_requests", "oauth_auth_codes", "token_families",
		"tokens", "nonces", "dpop_nonces", "auth_failures", "cimd_cache",
	} {
		if !tableExists(t, st2, table) {
			t.Errorf("table %q was not created by 0002_oauth.sql", table)
		}
	}
	var seeded string
	if err := st2.read.QueryRow(`SELECT value FROM server_state WHERE key = 'instance_id'`).Scan(&seeded); err != nil || seeded != "inst_keep" {
		t.Errorf("v1 data lost: value=%q err=%v", seeded, err)
	}

	// Idempotent re-run: nothing pending, no new backup, same version.
	again, err := st2.Migrate(ctx)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if again.PreviousVersion != 15 || again.CurrentVersion != 15 || len(again.Applied) != 0 || again.BackupPath != "" {
		t.Errorf("second Migrate = %+v, want no-op at version 15", again)
	}
}

// TestOAuthSchemaConstraints proves the CHECK and FOREIGN KEY constraints are
// actually enforced by SQLite after 0002_oauth.sql.
func TestOAuthSchemaConstraints(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	// Invalid registration_method is rejected by the CHECK constraint.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts, grant_types, response_types,
		   token_endpoint_auth_method, registration_method, registration_status, created_at)
		 VALUES ('cli_x','x','[]','[]','[]','[]','none','bogus','approved',1)`); !IsKind(convertError("insert", err), KindConstraint) {
		t.Errorf("invalid registration_method error = %v, want KindConstraint", err)
	}
	// Trusted console requires pre_registered.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO oauth_clients (client_id, client_name, redirect_uris, redirect_hosts, grant_types, response_types,
		   token_endpoint_auth_method, registration_method, registration_status, is_trusted_console, created_at)
		 VALUES ('cli_y','y','[]','[]','[]','[]','none','dcr','approved',1,1)`); !IsKind(convertError("insert", err), KindConstraint) {
		t.Errorf("trusted console with dcr error = %v, want KindConstraint", err)
	}
	// tokens.principal_id references principals(id).
	if err := st.CreateOAuthClient(ctx, OAuthClient{
		ClientID: "cli_z", ClientName: "z", RedirectURIs: []string{"https://example.test/cb"},
		RedirectHosts: []string{"https://example.test"}, GrantTypes: []string{"authorization_code"},
		ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none",
		RegistrationMethod: OAuthMethodDCR, RegistrationStatus: OAuthStatusApproved, CreatedAt: 1,
	}); err != nil {
		t.Fatalf("CreateOAuthClient: %v", err)
	}
	err := st.CreateTokenFamilyWithTokens(ctx, TokenFamily{
		FamilyID: "tf_x", PrincipalID: "owner_missing", Audience: "mcp", CreatedAt: 1, AbsoluteExpiresAt: 100,
	}, []Token{{
		ID: "tok_x", TokenHash: "hash_x", TokenType: TokenTypeAccess, FamilyID: "tf_x",
		PrincipalID: "owner_missing", Audience: "mcp", IssuedAt: 1, ExpiresAt: 100,
	}})
	if !IsKind(err, KindConstraint) {
		t.Errorf("token with unknown principal error = %v, want KindConstraint", err)
	}
}
