package store

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

// TestE0SpecAlignMigration0013 covers PR-E0's 0013_e0_spec_align.sql:
//   - Q4 A: node_e2ee is rebuilt with the §2.3.4 suite DEFAULT and every
//     existing row survives;
//   - Q6 A: mcp_idempotency is dropped while idempotency_keys remains.
func TestE0SpecAlignMigration0013(t *testing.T) {
	ctx := context.Background()
	list := mustEmbedded(t)
	if len(list) < 13 {
		t.Fatalf("embedded migrations = %d, want at least 13", len(list))
	}
	m := list[12]
	if m.Version != 13 || m.Name != "e0_spec_align" {
		t.Fatalf("13th migration = v%d %q, want v13 e0_spec_align", m.Version, m.Name)
	}

	st, err := Open(t.TempDir(), Options{Clock: platform.NewFakeClock(time.Unix(1700000800, 0).UTC())})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if res, err := st.MigrateWith(ctx, list[:12]); err != nil || res.CurrentVersion != 12 {
		t.Fatalf("migrate to v12: res=%+v err=%v", res, err)
	}
	// v12 still has mcp_idempotency and the legacy suite DEFAULT.
	if !tableExists(t, st, "mcp_idempotency") {
		t.Fatalf("mcp_idempotency missing before 0013")
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('node_p1','node','n1','active',1,1),
		        ('ai_p1','ai','ai1','active',1,1)`); err != nil {
		t.Fatalf("seed principals: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
		 VALUES ('node_p1','n1',0,2,0,'active',1)`); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO node_e2ee (node_id, public_key, kid, policy, supported, updated_at)
		 VALUES ('node_p1', X'0102', 'kid1', 'prefer', 1, 10)`); err != nil {
		t.Fatalf("seed node_e2ee: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO mcp_idempotency (principal_id, key, tool, request_hash, response_json, created_at, expires_at)
		 VALUES ('ai_p1','k1','mail_send','h1','{"plain":true}',1,9999999999)`); err != nil {
		t.Fatalf("seed mcp_idempotency: %v", err)
	}

	res, err := st.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade to latest: %v", err)
	}
	if res.PreviousVersion != 12 || res.CurrentVersion != 15 || len(res.Applied) != 3 ||
		res.Applied[0].Name != "e0_spec_align" || res.Applied[1].Name != "reauth_key_binding" || res.Applied[2].Name != "node_keys_jkt" {
		t.Fatalf("upgrade result = %+v", res)
	}
	if tableExists(t, st, "mcp_idempotency") {
		t.Errorf("mcp_idempotency table still exists after 0013")
	}
	if tableExists(t, st, "ix_mcp_idempotency_expires") {
		t.Errorf("ix_mcp_idempotency_expires still exists after 0013")
	}
	if !tableExists(t, st, "idempotency_keys") {
		t.Errorf("idempotency_keys table missing after 0013")
	}

	var ddl string
	if err := st.read.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'node_e2ee'`).Scan(&ddl); err != nil {
		t.Fatalf("node_e2ee DDL: %v", err)
	}
	if !bytes.Contains([]byte(ddl), []byte("DEFAULT 'DHKEM_P256_HKDF_SHA256/HKDF_SHA256/AES_256_GCM'")) {
		t.Errorf("node_e2ee.suite DEFAULT does not match §2.3.4: %s", ddl)
	}

	// The existing row survived the rebuild.
	row, err := st.NodeE2EEGet(ctx, "node_p1")
	if err != nil || row.Kid != "kid1" || row.Policy != "prefer" || !row.Supported ||
		!bytes.Equal(row.PublicKey, []byte{0x01, 0x02}) || row.UpdatedAt != 10 {
		t.Fatalf("node_e2ee row after 0013 = %+v err=%v", row, err)
	}

	// A new row inserted without suite gets the §2.3.4 DEFAULT.
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('node_p2','node','n2','active',1,1)`); err != nil {
		t.Fatalf("seed second node principal: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
		 VALUES ('node_p2','n2',0,2,0,'active',1)`); err != nil {
		t.Fatalf("seed second node: %v", err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO node_e2ee (node_id, policy, updated_at) VALUES ('node_p2', 'off', 20)`); err != nil {
		t.Fatalf("insert node_e2ee with default suite: %v", err)
	}
	row2, err := st.NodeE2EEGet(ctx, "node_p2")
	if err != nil || row2.Suite != "DHKEM_P256_HKDF_SHA256/HKDF_SHA256/AES_256_GCM" {
		t.Fatalf("default suite = %q err=%v, want §2.3.4 DEFAULT", row2.Suite, err)
	}
}

// TestIdempotencyKeysStoreSharedNamespace covers the store primitives used by
// Q6 A: one (principal_id, key) namespace, TTL expiry, and a duplicate insert
// surfacing as KindConstraint.
func TestIdempotencyKeysStoreSharedNamespace(t *testing.T) {
	ctx := context.Background()
	st := openMigratedStore(t)
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('ai_p1','ai','ai1','active',1,1)`); err != nil {
		t.Fatalf("seed principal: %v", err)
	}
	rec := IdempotencyRecord{
		PrincipalID: "ai_p1", Key: "k1", Endpoint: "mcp:mail_send", RequestHash: "h1",
		ResponseStatus: 200, ResponseJSONEnc: []byte{0xde, 0xad, 0xbe, 0xef}, CreatedAt: 100, ExpiresAt: 200,
	}
	if err := st.IdempotencyPut(ctx, rec); err != nil {
		t.Fatalf("IdempotencyPut: %v", err)
	}
	got, found, err := st.IdempotencyGet(ctx, "ai_p1", "k1", 150)
	if err != nil || !found || got.Endpoint != "mcp:mail_send" || got.RequestHash != "h1" ||
		got.ResponseStatus != 200 || !bytes.Equal(got.ResponseJSONEnc, rec.ResponseJSONEnc) || got.ExpiresAt != 200 {
		t.Fatalf("IdempotencyGet = %+v found=%v err=%v", got, found, err)
	}
	// Expired records are treated as absent.
	if _, found, err := st.IdempotencyGet(ctx, "ai_p1", "k1", 200); err != nil || found {
		t.Fatalf("expired IdempotencyGet = found %v err %v, want absent", found, err)
	}
	// Same (principal, key) again is a constraint violation (collision across
	// endpoints is decided by the caller).
	dup := rec
	dup.Endpoint = "jobs:enqueue"
	dup.ResponseJSONEnc = []byte{0x01}
	if err := st.IdempotencyPut(ctx, dup); !IsKind(err, KindConstraint) {
		t.Fatalf("duplicate IdempotencyPut = %v, want KindConstraint", err)
	}
	// A later put after expiry prunes the expired row and succeeds.
	rec2 := rec
	rec2.Endpoint = "jobs:enqueue"
	rec2.CreatedAt, rec2.ExpiresAt = 200, 300
	if err := st.IdempotencyPut(ctx, rec2); err != nil {
		t.Fatalf("IdempotencyPut after expiry: %v", err)
	}
	got, found, err = st.IdempotencyGet(ctx, "ai_p1", "k1", 250)
	if err != nil || !found || got.Endpoint != "jobs:enqueue" {
		t.Fatalf("IdempotencyGet after reuse = %+v found=%v err=%v", got, found, err)
	}
}
