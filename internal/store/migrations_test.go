package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

func mustEmbedded(t *testing.T) []Migration {
	t.Helper()
	list, err := EmbeddedMigrations()
	if err != nil {
		t.Fatalf("EmbeddedMigrations: %v", err)
	}
	if len(list) == 0 {
		t.Fatalf("no embedded migrations")
	}
	return list
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func schemaVersion(t *testing.T, st *Store) int64 {
	t.Helper()
	var v int64
	if err := st.read.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	return v
}

func tableExists(t *testing.T, st *Store, name string) bool {
	t.Helper()
	var n int
	if err := st.read.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n); err != nil {
		t.Fatalf("sqlite_master lookup %s: %v", name, err)
	}
	return n > 0
}

func TestEmbeddedMigrationsAreValid(t *testing.T) {
	list := mustEmbedded(t)
	if list[0].Version != 1 || list[0].Name != "init" {
		t.Fatalf("first embedded migration = %+v, want 0001_init", list)
	}
	for i, m := range list {
		if m.Version != int64(i+1) {
			t.Errorf("migration %d has version %d, want %d", i, m.Version, i+1)
		}
		if len(m.SQL) == 0 {
			t.Errorf("migration v%d has empty SQL", m.Version)
		}
	}
	sql := list[0].SQL
	for _, want := range []string{
		"CREATE TABLE server_keys", "CREATE TABLE revoked_key_ids", "CREATE TABLE server_secrets",
		"CREATE TABLE audit_logs", "CREATE TABLE config_docs", "CREATE TABLE principals",
		"CREATE TABLE server_state", "CREATE TABLE IF NOT EXISTS schema_migrations",
		"CREATE UNIQUE INDEX ux_server_keys_active", "CREATE UNIQUE INDEX ux_principals_name",
		"CREATE TRIGGER audit_logs_no_update", "CREATE TRIGGER audit_logs_no_delete",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("0001_init.sql is missing %q", want)
		}
	}
}

func TestLoadMigrationsValidation(t *testing.T) {
	good := fstest.MapFS{
		"0002_second.sql": &fstest.MapFile{Data: []byte("CREATE TABLE b (id INTEGER);")},
		"0001_first.sql":  &fstest.MapFile{Data: []byte("CREATE TABLE a (id INTEGER);")},
	}
	list, err := loadMigrations(good)
	if err != nil {
		t.Fatalf("loadMigrations valid: %v", err)
	}
	if len(list) != 2 || list[0].Version != 1 || list[1].Version != 2 || list[0].Name != "first" || list[1].Name != "second" {
		t.Fatalf("loadMigrations result = %+v", list)
	}

	cases := []struct {
		name string
		fsys fstest.MapFS
	}{
		{"bad file name", fstest.MapFS{"1_first.sql": &fstest.MapFile{Data: []byte("x")}}},
		{"non sql file", fstest.MapFS{"README.md": &fstest.MapFile{Data: []byte("x")}}},
		{"version gap", fstest.MapFS{
			"0001_a.sql": &fstest.MapFile{Data: []byte("x")},
			"0003_c.sql": &fstest.MapFile{Data: []byte("x")},
		}},
		{"does not start at 1", fstest.MapFS{"0002_b.sql": &fstest.MapFile{Data: []byte("x")}}},
		{"zero version", fstest.MapFS{"0000_a.sql": &fstest.MapFile{Data: []byte("x")}}},
		{"empty sql", fstest.MapFS{"0001_a.sql": &fstest.MapFile{Data: nil}}},
		{"empty dir", fstest.MapFS{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadMigrations(tc.fsys); err == nil {
				t.Errorf("loadMigrations(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestMigrateEmptyDatabaseToLatest(t *testing.T) {
	fake := platform.NewFakeClock(time.Unix(1700000000, 0))
	dir := t.TempDir()
	st, err := Open(dir, Options{Clock: fake})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()

	// Acceptance 1 (part): empty database -> latest.
	res, err := st.Migrate(ctx)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if res.PreviousVersion != 0 || res.CurrentVersion != 15 {
		t.Errorf("versions = %d -> %d, want 0 -> 15", res.PreviousVersion, res.CurrentVersion)
	}
	if len(res.Applied) != 15 || res.Applied[0].Version != 1 || res.Applied[0].Name != "init" ||
		res.Applied[1].Version != 2 || res.Applied[1].Name != "oauth" ||
		res.Applied[2].Version != 3 || res.Applied[2].Name != "console_auth" ||
		res.Applied[3].Version != 4 || res.Applied[3].Name != "console_oauth_admin" ||
		res.Applied[4].Version != 5 || res.Applied[4].Name != "snp_nodes" ||
		res.Applied[5].Version != 6 || res.Applied[5].Name != "authz_manifest" ||
		res.Applied[6].Version != 7 || res.Applied[6].Name != "jobs" ||
		res.Applied[7].Version != 8 || res.Applied[7].Name != "files" ||
		res.Applied[8].Version != 9 || res.Applied[8].Name != "board_events" ||
		res.Applied[9].Version != 10 || res.Applied[9].Name != "dav_app_passwords" ||
		res.Applied[10].Version != 11 || res.Applied[10].Name != "mcp_idempotency" ||
		res.Applied[11].Version != 12 || res.Applied[11].Name != "snp_server_p256_key" ||
		res.Applied[12].Version != 13 || res.Applied[12].Name != "e0_spec_align" ||
		res.Applied[13].Version != 14 || res.Applied[13].Name != "reauth_key_binding" ||
		res.Applied[14].Version != 15 || res.Applied[14].Name != "node_keys_jkt" {
		t.Errorf("applied = %+v, want [{1 init} {2 oauth} {3 console_auth} {4 console_oauth_admin} {5 snp_nodes} {6 authz_manifest} {7 jobs} {8 files} {9 board_events} {10 dav_app_passwords} {11 mcp_idempotency} {12 snp_server_p256_key} {13 e0_spec_align} {14 reauth_key_binding} {15 node_keys_jkt}]", res.Applied)
	}
	if res.BackupPath != "" {
		t.Errorf("fresh database should not be backed up, got %q", res.BackupPath)
	}
	if res.Applied[0].AppliedAt != 1700000000 {
		t.Errorf("applied_at = %d, want clock time 1700000000", res.Applied[0].AppliedAt)
	}

	// schema_migrations row: name, checksum (sha256 of the embedded SQL file), applied_at.
	var name, checksum string
	var appliedAt int64
	if err := st.read.QueryRow(`SELECT name, checksum, applied_at FROM schema_migrations WHERE version = 1`).Scan(&name, &checksum, &appliedAt); err != nil {
		t.Fatalf("schema_migrations row: %v", err)
	}
	embedded := mustEmbedded(t)
	if name != "init" {
		t.Errorf("schema_migrations.name = %q, want init", name)
	}
	if want := sha256Hex(embedded[0].SQL); checksum != want {
		t.Errorf("schema_migrations.checksum = %q, want %q", checksum, want)
	}
	if appliedAt != 1700000000 {
		t.Errorf("schema_migrations.applied_at = %d, want 1700000000", appliedAt)
	}

	for _, table := range []string{
		"schema_migrations", "server_state", "server_keys", "revoked_key_ids",
		"server_secrets", "audit_logs", "config_docs", "principals",
		"oauth_clients", "oauth_authorize_requests", "oauth_auth_codes", "token_families",
		"tokens", "nonces", "dpop_nonces", "auth_failures", "cimd_cache",
		"webauthn_credentials", "totp_credentials", "device_keys",
		"console_sessions", "console_challenges", "reauth_tokens", "principal_grants",
		"node_pairings", "node_groups", "nodes", "node_keys", "node_e2ee", "node_mounts",
		"node_manifests", "node_operations", "node_docs", "signs", "node_requests",
		"snp_kill_switch", "snp_bundle_state",
		"guardrails", "stops", "approvals", "guides", "guide_proposals", "node_events",
		"blobs", "folders", "files", "share_links", "share_hit_windows", "uploads", "upload_parts",
	} {
		if !tableExists(t, st, table) {
			t.Errorf("table %q was not created", table)
		}
	}
	for _, trg := range []string{"audit_logs_no_update", "audit_logs_no_delete"} {
		var n int
		if err := st.read.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = ?`, trg).Scan(&n); err != nil || n != 1 {
			t.Errorf("trigger %q missing (n=%d err=%v)", trg, n, err)
		}
	}

	// Second run: nothing pending, no new backup.
	again, err := st.Migrate(ctx)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if again.PreviousVersion != 15 || again.CurrentVersion != 15 || len(again.Applied) != 0 || again.BackupPath != "" {
		t.Errorf("second Migrate = %+v, want no-op at version 15", again)
	}
	// 0012 drops the legacy snp_server_keys table: the final applied schema
	// never contains it.
	if tableExists(t, st, "snp_server_keys") {
		t.Errorf("snp_server_keys table still exists after migration 0012")
	}
	// 0013 (PR-E0): mcp_idempotency is gone (Q6 A) and node_e2ee.suite uses
	// the §2.3.4 DEFAULT (Q4 A) while the table still exists.
	if tableExists(t, st, "mcp_idempotency") {
		t.Errorf("mcp_idempotency table still exists after migration 0013")
	}
	if !tableExists(t, st, "node_e2ee") || !tableExists(t, st, "idempotency_keys") {
		t.Errorf("node_e2ee / idempotency_keys missing after migration 0013")
	}
	var suiteDDL string
	if err := st.read.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'node_e2ee'`).Scan(&suiteDDL); err != nil {
		t.Fatalf("node_e2ee DDL: %v", err)
	}
	if !strings.Contains(suiteDDL, "DEFAULT 'DHKEM_P256_HKDF_SHA256/HKDF_SHA256/AES_256_GCM'") {
		t.Errorf("node_e2ee.suite DEFAULT after 0013 = %q, want the §2.3.4 DEFAULT", suiteDDL)
	}
	// server_keys accepts the snp_server_p256 purpose and still rejects others.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, status, created_at) VALUES ('k_snp_p256','snp_server_p256','ECDSA_P256',X'00','active',1)`); err != nil {
		t.Errorf("server_keys CHECK rejected purpose snp_server_p256 after 0012: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO server_keys (key_id, purpose, alg, public_key, status, created_at) VALUES ('k_bad','snp_not_a_purpose','ECDSA_P256',X'00','active',1)`); err == nil {
		t.Errorf("server_keys CHECK accepted an unknown purpose after 0012")
	}
}

const fixtureV2SQL = `CREATE TABLE fixture_items (
  id    INTEGER PRIMARY KEY,
  label TEXT NOT NULL
);
INSERT INTO fixture_items (id, label) VALUES (1, 'kept');
`

// TestMigrateUpgradesPreviousVersionFixture covers acceptance 1 (previous
// version database fixture -> latest): a database produced by v1 is upgraded
// in place to v2, a pre-migration backup of the v1 state is kept, and data is
// preserved.
func TestMigrateUpgradesPreviousVersionFixture(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	v1 := mustEmbedded(t)[0]
	v2 := Migration{Version: 2, Name: "fixture", SQL: fixtureV2SQL}

	st, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// The v1-only database is the "previous version" fixture.
	if res, err := st.MigrateWith(ctx, []Migration{v1}); err != nil || res.CurrentVersion != 1 {
		t.Fatalf("fixture MigrateWith(v1): res=%+v err=%v", res, err)
	}
	if _, err := st.write.ExecContext(ctx, `INSERT INTO server_state (key, value, updated_at) VALUES ('instance_id','inst_keep',1)`); err != nil {
		t.Fatalf("seed server_state: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Upgrade the existing v1 database to the latest list (v1 + v2).
	st2, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	res, err := st2.MigrateWith(ctx, []Migration{v1, v2})
	if err != nil {
		t.Fatalf("upgrade MigrateWith: %v", err)
	}
	if res.PreviousVersion != 1 || res.CurrentVersion != 2 {
		t.Errorf("versions = %d -> %d, want 1 -> 2", res.PreviousVersion, res.CurrentVersion)
	}
	if len(res.Applied) != 1 || res.Applied[0].Version != 2 || res.Applied[0].Name != "fixture" {
		t.Errorf("applied = %+v, want only v2 fixture", res.Applied)
	}
	wantBackup := filepath.Join(dir, "suzumemcp.db.pre-migrate-v2")
	if res.BackupPath != wantBackup {
		t.Errorf("backup path = %q, want %q", res.BackupPath, wantBackup)
	}
	if _, err := os.Stat(wantBackup); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(wantBackup)
		if err != nil {
			t.Fatalf("stat backup: %v", err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("backup permissions = %o, want no group/other access", perm)
		}
	}
	// The backup holds the v1 state: server_state seeded above, no v2 table.
	dest := filepath.Join(t.TempDir(), "restore")
	restoreDir := filepath.Dir(dest)
	if err := copyFile(wantBackup, filepath.Join(restoreDir, DBFileName)); err != nil {
		t.Fatalf("copy backup: %v", err)
	}
	restored, err := Open(restoreDir, Options{})
	if err != nil {
		t.Fatalf("open restored backup: %v", err)
	}
	defer restored.Close()
	if got := schemaVersion(t, restored); got != 1 {
		t.Errorf("backup schema version = %d, want 1", got)
	}
	if tableExists(t, restored, "fixture_items") {
		t.Errorf("backup unexpectedly contains the v2 table")
	}
	var seeded string
	if err := restored.read.QueryRow(`SELECT value FROM server_state WHERE key = 'instance_id'`).Scan(&seeded); err != nil || seeded != "inst_keep" {
		t.Errorf("backup server_state = %q err=%v, want inst_keep", seeded, err)
	}

	// The upgraded database has v2 applied atop the preserved v1 data.
	if got := schemaVersion(t, st2); got != 2 {
		t.Errorf("upgraded schema version = %d, want 2", got)
	}
	if !tableExists(t, st2, "fixture_items") {
		t.Errorf("fixture_items was not created")
	}
	var label string
	if err := st2.read.QueryRow(`SELECT label FROM fixture_items WHERE id = 1`).Scan(&label); err != nil || label != "kept" {
		t.Errorf("fixture_items row = %q err=%v, want kept", label, err)
	}
	if err := st2.read.QueryRow(`SELECT value FROM server_state WHERE key = 'instance_id'`).Scan(&seeded); err != nil || seeded != "inst_keep" {
		t.Errorf("upgraded server_state = %q err=%v, want inst_keep", seeded, err)
	}
	var count int
	if err := st2.read.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil || count != 2 {
		t.Errorf("schema_migrations rows = %d err=%v, want 2", count, err)
	}

	// Running the same list again is a no-op.
	again, err := st2.MigrateWith(ctx, []Migration{v1, v2})
	if err != nil || len(again.Applied) != 0 || again.CurrentVersion != 2 {
		t.Errorf("re-run MigrateWith = %+v err=%v, want no-op", again, err)
	}
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}

// TestMigrateMidFailureRollsBackEverything covers acceptance 1 (mid-way
// failure rollback): when a later pending migration fails, the migration that
// already ran in the same transaction is rolled back too.
func TestMigrateMidFailureRollsBackEverything(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	v1 := mustEmbedded(t)[0]
	v2 := Migration{Version: 2, Name: "ok_table", SQL: `CREATE TABLE should_rollback (id INTEGER PRIMARY KEY);
INSERT INTO should_rollback (id) VALUES (1);`}
	vBad := Migration{Version: 3, Name: "bad", SQL: `CREATE TABLE partial_step (id INTEGER PRIMARY KEY);
INSERT INTO no_such_table (id) VALUES (1);`}

	st, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if _, err := st.MigrateWith(ctx, []Migration{v1}); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	if _, err := st.write.ExecContext(ctx, `INSERT INTO server_state (key, value, updated_at) VALUES ('keep','yes',1)`); err != nil {
		t.Fatalf("seed server_state: %v", err)
	}

	_, err = st.MigrateWith(ctx, []Migration{v1, v2, vBad})
	if !IsKind(err, KindMigration) {
		t.Fatalf("failing MigrateWith error = %v (%q), want KindMigration", err, KindOf(err))
	}
	if !strings.Contains(err.Error(), "0003_bad") {
		t.Errorf("error should name the failing migration, got %q", err.Error())
	}

	// The database is still at v1: nothing from v2 or vBad survived.
	if got := schemaVersion(t, st); got != 1 {
		t.Errorf("schema version after failure = %d, want 1", got)
	}
	if tableExists(t, st, "should_rollback") {
		t.Errorf("should_rollback survived the rollback")
	}
	if tableExists(t, st, "partial_step") {
		t.Errorf("partial_step survived the rollback")
	}
	var keep string
	if err := st.read.QueryRow(`SELECT value FROM server_state WHERE key = 'keep'`).Scan(&keep); err != nil || keep != "yes" {
		t.Errorf("pre-existing data lost: value=%q err=%v", keep, err)
	}
	var rows int
	if err := st.read.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("schema_migrations rows = %d err=%v, want 1", rows, err)
	}

	// The failed attempt wrote a backup of the v1 state before starting.
	backupV3 := filepath.Join(dir, "suzumemcp.db.pre-migrate-v3")
	if _, err := os.Stat(backupV3); err != nil {
		t.Errorf("expected pre-migrate-v3 backup after failed run: %v", err)
	}

	// After a failure the database is usable: a corrected migration list applies.
	if res, err := st.MigrateWith(ctx, []Migration{v1, v2}); err != nil || res.CurrentVersion != 2 || !tableExists(t, st, "should_rollback") {
		t.Errorf("recovery MigrateWith = %+v err=%v", res, err)
	}
}

// TestMigrateChecksumTamperRejected covers acceptance 1 (checksum tampering is
// refused): an applied migration whose stored checksum (or name) differs from
// the embedded SQL stops Migrate before anything is applied.
// openV1Store returns a store with only migration 0001 applied (the
// "previous version" fixture for checksum tampering tests).
func openV1Store(t *testing.T) *Store {
	t.Helper()
	st := openTestStore(t)
	if _, err := st.MigrateWith(context.Background(), []Migration{mustEmbedded(t)[0]}); err != nil {
		t.Fatalf("MigrateWith(v1): %v", err)
	}
	return st
}

func TestMigrateChecksumTamperRejected(t *testing.T) {
	ctx := context.Background()
	v1 := mustEmbedded(t)[0]
	v2 := Migration{Version: 2, Name: "fixture", SQL: fixtureV2SQL}

	t.Run("stored checksum tampered", func(t *testing.T) {
		st := openV1Store(t)
		if _, err := st.write.ExecContext(ctx, `UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1`); err != nil {
			t.Fatalf("tamper checksum: %v", err)
		}
		_, err := st.MigrateWith(ctx, []Migration{v1, v2})
		if !IsKind(err, KindChecksumMismatch) {
			t.Fatalf("error = %v, want KindChecksumMismatch", err)
		}
		if !strings.Contains(err.Error(), "checksum mismatch") {
			t.Errorf("error text = %q, want checksum mismatch", err.Error())
		}
		if got := schemaVersion(t, st); got != 1 {
			t.Errorf("schema version = %d, want 1 (v2 must not be applied)", got)
		}
		if tableExists(t, st, "fixture_items") {
			t.Errorf("v2 was applied despite checksum mismatch")
		}
	})

	t.Run("embedded sql modified", func(t *testing.T) {
		st := openV1Store(t)
		modified := v1
		modified.SQL = v1.SQL + "\n-- tampered\n"
		_, err := st.MigrateWith(ctx, []Migration{modified, v2})
		if !IsKind(err, KindChecksumMismatch) {
			t.Fatalf("error = %v, want KindChecksumMismatch", err)
		}
		if got := schemaVersion(t, st); got != 1 {
			t.Errorf("schema version = %d, want 1", got)
		}
	})

	t.Run("applied name differs", func(t *testing.T) {
		st := openV1Store(t)
		if _, err := st.write.ExecContext(ctx, `UPDATE schema_migrations SET name = 'renamed' WHERE version = 1`); err != nil {
			t.Fatalf("tamper name: %v", err)
		}
		if _, err := st.MigrateWith(ctx, []Migration{v1, v2}); !IsKind(err, KindChecksumMismatch) {
			t.Fatalf("error = %v, want KindChecksumMismatch", err)
		}
	})

	t.Run("database newer than binary", func(t *testing.T) {
		st := openV1Store(t)
		if _, err := st.MigrateWith(ctx, []Migration{v1, v2}); err != nil {
			t.Fatalf("apply v2: %v", err)
		}
		_, err := st.MigrateWith(ctx, []Migration{v1})
		if !IsKind(err, KindMigration) {
			t.Fatalf("error = %v, want KindMigration", err)
		}
		if !strings.Contains(err.Error(), "newer than this binary") {
			t.Errorf("error text = %q, want newer-than-binary explanation", err.Error())
		}
	})
}

func TestMigrateRejectsInvalidMigrationLists(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	if _, err := st.MigrateWith(ctx, nil); !IsKind(err, KindMigration) {
		t.Errorf("nil list error = %v, want KindMigration", err)
	}
	if _, err := st.MigrateWith(ctx, []Migration{{Version: 2, Name: "b", SQL: "SELECT 1;"}}); !IsKind(err, KindMigration) {
		t.Errorf("list not starting at 1 error = %v", err)
	}
	if _, err := st.MigrateWith(ctx, []Migration{
		{Version: 1, Name: "a", SQL: "SELECT 1;"},
		{Version: 3, Name: "c", SQL: "SELECT 1;"},
	}); !IsKind(err, KindMigration) {
		t.Errorf("gap list error = %v", err)
	}
	if _, err := st.MigrateWith(ctx, []Migration{{Version: 1, Name: "a", SQL: ""}}); !IsKind(err, KindMigration) {
		t.Errorf("empty SQL error = %v", err)
	}
}

func TestMigrateRecordsAppliedAtFromStoreClock(t *testing.T) {
	fake := platform.NewFakeClock(time.Unix(1800000000, 0))
	st, err := Open(t.TempDir(), Options{Clock: fake})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	var appliedAt int64
	if err := st.read.QueryRow(`SELECT applied_at FROM schema_migrations WHERE version = 1`).Scan(&appliedAt); err != nil {
		t.Fatalf("read applied_at: %v", err)
	}
	if appliedAt != 1800000000 {
		t.Errorf("applied_at = %d, want 1800000000", appliedAt)
	}
}

func TestMigrateWrapperOnBadEmbeddedList(t *testing.T) {
	// A typed store error from MigrateWith is preserved (errors.As works).
	st := openMigratedStore(t)
	_, err := st.MigrateWith(context.Background(), []Migration{{Version: 2, Name: "x", SQL: "SELECT 1;"}})
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindMigration {
		t.Errorf("error %v does not unwrap to *Error KindMigration", err)
	}
}
