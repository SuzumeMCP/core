package store

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestNodeKeysJKTMigration0015 covers 0015_node_keys_jkt.sql:
//   - migrations 0001-0014 are unchanged (pinned checksums);
//   - node_keys gains jkt TEXT NOT NULL with UNIQUE INDEX ux_node_keys_jkt
//     (like device_keys.jkt) and ux_node_keys_active is recreated;
//   - a v14 database with an existing node_keys row upgrades by applying only
//     0015, keeps the row unchanged and gives it a unique legacy placeholder jkt;
//   - NOT NULL, UNIQUE(jkt), the status CHECK and the one-active-key index
//     are enforced after the rebuild.
func TestNodeKeysJKTMigration0015(t *testing.T) {
	ctx := context.Background()
	list := mustEmbedded(t)
	if len(list) < 15 {
		t.Fatalf("embedded migrations = %d, want at least 15", len(list))
	}
	m := list[14]
	if m.Version != 15 || m.Name != "node_keys_jkt" {
		t.Fatalf("15th migration = v%d %q, want v15 node_keys_jkt", m.Version, m.Name)
	}

	// 0001-0014 are checksum-protected: they must never be modified.
	wantChecksums := []string{
		"204f82bb7cc7b295478857b9062e4ad42646311ef8ea2d58a29458ad1a639661", // 0001_init
		"501e9aa3d6df0452ccc3a3dc0d4d648668c42b4f900b4381cf2e1fcc65ad397a", // 0002_oauth
		"adc58162e38f134505e224208d966847271c047c1f1ee04deb76ea4dc34ab647", // 0003_console_auth
		"92288dee2d870afa7d9afd127d33529b430990b6533b5217ece1ad07fe09ad53", // 0004_console_oauth_admin
		"ae8b134db1e35ff57ebd814d0e6fce79691dfbb70bde28330bd35e0094ea216d", // 0005_snp_nodes
		"fc5027f0dc07415e196a12308ede6e71486bfae60a03b91115632ed245e244b6", // 0006_authz_manifest
		"db40f78af983db520cb029028ec508f4c1df4ca745b12d571056cf0b33430c88", // 0007_jobs
		"c85ac36bb4639a99306d9dd63fa90b741421dd6b0d52bda1740b19abea171d7b", // 0008_files
		"89285c2076db76fb29768c61620fd12b27eea921caaffd57298db8fe44562648", // 0009_board_events
		"ee4a4d1759a331d43ca9abfd55c32394a4e5171e65e4c90f3b76b4eeb1f999c8", // 0010_dav_app_passwords
		"104ce76cf0a3bbffb90ac820930a12b149e6ce738e023fc9858dc1cc7b212c4e", // 0011_mcp_idempotency
		"10c68798969be9e71a133e6ff0de4284255f2030cbbda40ae1a153fe25760920", // 0012_snp_server_p256_key
		"7cac69a9822ce369aac2f7807ed20a06a0db39b52322ea83032c5991caaf6582", // 0013_e0_spec_align
		"ce7f802b9e3508218f5512801b7ef7c4706229790a3533b2d849e661a798abb5", // 0014_reauth_key_binding
	}
	for i, want := range wantChecksums {
		if got := list[i].checksum(); got != want {
			t.Errorf("migration v%d %s checksum = %s, want %s (earlier migrations must not change)", list[i].Version, list[i].Name, got, want)
		}
	}
	if strings.Contains(list[4].SQL, "jkt") {
		t.Errorf("0005_snp_nodes.sql mentions jkt; earlier migrations must stay unchanged")
	}
	for _, want := range []string{
		"jkt        TEXT NOT NULL",
		"CREATE UNIQUE INDEX ux_node_keys_jkt ON node_keys(jkt)",
		"CREATE UNIQUE INDEX ux_node_keys_active ON node_keys(node_id) WHERE status = 'active'",
	} {
		if !strings.Contains(m.SQL, want) {
			t.Errorf("0015_node_keys_jkt.sql is missing %q", want)
		}
	}

	// Upgrade path: a v14 database with an existing node_keys row.
	st, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if res, err := st.MigrateWith(ctx, list[:14]); err != nil || res.CurrentVersion != 14 {
		t.Fatalf("migrate to v14: res=%+v err=%v", res, err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO principals (id, kind, name, status, created_at, updated_at)
		 VALUES ('node_m1', 'node', 'legacy-node', 'active', 1, 1),
		        ('node_m2', 'node', 'node-2', 'active', 1, 1)`); err != nil {
		t.Fatalf("seed principals: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
		 VALUES ('node_m1', 'legacy-node', 0, 2, 0, 'active', 1),
		        ('node_m2', 'node-2', 0, 2, 0, 'active', 1)`); err != nil {
		t.Fatalf("seed nodes: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO node_keys (node_id, key_id, public_key, alg, status, created_at)
		 VALUES ('node_m1', 'sha256:legacykey', X'3001', 'ecdsa-p256-sha256', 'retired', 1000)`); err != nil {
		t.Fatalf("seed v14 node_keys: %v", err)
	}

	res, err := st.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade to latest: %v", err)
	}
	if res.PreviousVersion != 14 || res.CurrentVersion != 15 || len(res.Applied) != 1 || res.Applied[0].Name != "node_keys_jkt" {
		t.Fatalf("upgrade result = %+v", res)
	}

	// The existing row survives the rebuild; its jkt is a legacy placeholder.
	var keyID, jkt, alg, status string
	var pub []byte
	var createdAt int64
	if err := st.read.QueryRowContext(ctx,
		`SELECT key_id, jkt, public_key, alg, status, created_at FROM node_keys WHERE node_id = 'node_m1' AND key_id = 'sha256:legacykey'`).
		Scan(&keyID, &jkt, &pub, &alg, &status, &createdAt); err != nil {
		t.Fatalf("existing node_keys row lost by 0015: %v", err)
	}
	if keyID != "sha256:legacykey" || !bytes.Equal(pub, []byte{0x30, 0x01}) || alg != "ecdsa-p256-sha256" || status != "retired" || createdAt != 1000 {
		t.Fatalf("existing node_keys row changed: keyID=%q pub=%x alg=%q status=%q created_at=%d", keyID, pub, alg, status, createdAt)
	}
	if !strings.HasPrefix(jkt, "legacy:") {
		t.Fatalf("legacy jkt = %q, want legacy:<rowid> placeholder", jkt)
	}

	// jkt is NOT NULL on the rebuilt table.
	jktNotNull := false
	rows, err := st.read.Query(`PRAGMA table_info(node_keys)`)
	if err != nil {
		t.Fatalf("PRAGMA table_info(node_keys): %v", err)
	}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		if name == "jkt" {
			jktNotNull = notnull == 1
		}
	}
	rows.Close()
	if !jktNotNull {
		t.Fatalf("node_keys.jkt is not NOT NULL after 0015")
	}

	// Both unique indexes exist after the rebuild.
	for _, idx := range []string{"ux_node_keys_jkt", "ux_node_keys_active"} {
		var ddl string
		err := st.read.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?`, idx).Scan(&ddl)
		if err != nil || !strings.Contains(strings.ToUpper(ddl), "UNIQUE") {
			t.Errorf("index %s missing or not UNIQUE after 0015: ddl=%q err=%v", idx, ddl, err)
		}
	}

	// New rows must carry jkt; duplicate jkt, missing/NULL jkt, invalid status
	// and a second active key are all rejected by SQLite.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO node_keys (node_id, key_id, jkt, public_key, alg, status, created_at)
		 VALUES ('node_m2', 'sha256:newkey', 'jkt-new-2', X'3002', 'ecdsa-p256-sha256', 'active', 2000)`); err != nil {
		t.Fatalf("insert node_keys with jkt: %v", err)
	}
	ref, err := st.NodeKeyByJKT(ctx, "jkt-new-2")
	if err != nil || ref.NodeID != "node_m2" || ref.KeyID != "sha256:newkey" || ref.JKT != "jkt-new-2" {
		t.Fatalf("NodeKeyByJKT = %+v %v", ref, err)
	}
	expectConstraint := func(name, query string, args ...any) {
		t.Helper()
		_, err := st.write.ExecContext(ctx, query, args...)
		if !IsKind(convertError("exec", err), KindConstraint) {
			t.Errorf("%s error = %v, want KindConstraint", name, err)
		}
	}
	// Duplicate jkt (even on a different node and status).
	expectConstraint("duplicate jkt",
		`INSERT INTO node_keys (node_id, key_id, jkt, public_key, alg, status, created_at)
		 VALUES ('node_m1', 'sha256:other', 'jkt-new-2', X'3003', 'ecdsa-p256-sha256', 'retired', 3000)`)
	// NULL jkt.
	expectConstraint("NULL jkt",
		`INSERT INTO node_keys (node_id, key_id, jkt, public_key, alg, status, created_at)
		 VALUES ('node_m1', 'sha256:nulljkt', NULL, X'3004', 'ecdsa-p256-sha256', 'retired', 3000)`)
	// Missing jkt (no DEFAULT on the rebuilt column).
	expectConstraint("missing jkt",
		`INSERT INTO node_keys (node_id, key_id, public_key, alg, status, created_at)
		 VALUES ('node_m1', 'sha256:nojkt', X'3005', 'ecdsa-p256-sha256', 'retired', 3000)`)
	// Invalid status CHECK.
	expectConstraint("bad status",
		`INSERT INTO node_keys (node_id, key_id, jkt, public_key, alg, status, created_at)
		 VALUES ('node_m1', 'sha256:badstatus', 'jkt-bad', X'3006', 'ecdsa-p256-sha256', 'bogus', 3000)`)
	// Second active key for node_m2 violates ux_node_keys_active.
	expectConstraint("second active key",
		`INSERT INTO node_keys (node_id, key_id, jkt, public_key, alg, status, created_at)
		 VALUES ('node_m2', 'sha256:active2', 'jkt-active-2', X'3007', 'ecdsa-p256-sha256', 'active', 3000)`)

	// Every embedded migration is also valid on a fresh database.
	fresh := openMigratedStore(t)
	if got := schemaVersion(t, fresh); got != 15 {
		t.Fatalf("fresh schema version = %d, want 15", got)
	}
}
