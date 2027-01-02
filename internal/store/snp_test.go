package store

import (
	"context"
	"strings"
	"testing"
)

// TestSNPMigration0005Schema checks that the embedded 0005_snp_nodes.sql file
// still carries all 13 §2.3.4 tables (its text is immutable because earlier
// checksums are verified), that the migrations before it are untouched (still
// version 4 console_oauth_admin), and that the final applied schema no longer
// has the legacy snp_server_keys table (dropped by 0012).
func TestSNPMigration0005Schema(t *testing.T) {
	list := mustEmbedded(t)
	if len(list) < 5 {
		t.Fatalf("embedded migrations = %d, want at least 5", len(list))
	}
	m := list[4]
	if m.Version != 5 || m.Name != "snp_nodes" {
		t.Fatalf("fifth migration = v%d %q, want v5 snp_nodes", m.Version, m.Name)
	}
	for _, want := range []string{
		"CREATE TABLE node_pairings", "CREATE TABLE node_groups", "CREATE TABLE nodes",
		"CREATE TABLE node_keys", "CREATE TABLE node_e2ee", "CREATE TABLE node_mounts",
		"CREATE TABLE node_manifests", "CREATE TABLE node_operations", "CREATE TABLE node_docs",
		"CREATE TABLE signs", "CREATE TABLE node_requests", "CREATE TABLE snp_kill_switch",
		"CREATE TABLE snp_bundle_state", "CREATE TABLE snp_server_keys",
		"CREATE UNIQUE INDEX ux_node_keys_active", "verified_protocol_major",
	} {
		if !strings.Contains(m.SQL, want) {
			t.Errorf("0005_snp_nodes.sql is missing %q", want)
		}
	}
	if list[3].Version != 4 || list[3].Name != "console_oauth_admin" {
		t.Errorf("0004 changed: %+v", list[3])
	}
	st := openMigratedStore(t)
	for _, table := range []string{
		"node_pairings", "node_groups", "nodes", "node_keys", "node_e2ee", "node_mounts",
		"node_manifests", "node_operations", "node_docs", "signs", "node_requests",
		"snp_kill_switch", "snp_bundle_state",
	} {
		if !tableExists(t, st, table) {
			t.Errorf("table %q missing after migration 5", table)
		}
	}
	if tableExists(t, st, "snp_server_keys") {
		t.Errorf("legacy table snp_server_keys still exists in the final applied schema")
	}
}

func TestPairingStateMachineStore(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	p := Pairing{
		PairingID: "pair_01", NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn",
		ServerKeyID: "srv", CreatedAt: 1000, ExpiresAt: 1600, Name: "desk-pc", Platform: "windows/amd64",
	}
	if err := st.PairingCreate(ctx, p); err != nil {
		t.Fatalf("PairingCreate: %v", err)
	}
	got, err := st.PairingGet(ctx, p.PairingID)
	if err != nil || got.Status != PairingCommitted || got.Name != "desk-pc" || got.Platform != "windows/amd64" {
		t.Fatalf("PairingGet = %+v %v", got, err)
	}
	if n, err := st.PairingCountPending(ctx, 1000); err != nil || n != 1 {
		t.Errorf("pending = %d %v, want 1", n, err)
	}
	// Reveal marks revealed once.
	ok, err := st.PairingMarkRevealed(ctx, p.PairingID, "spki-b64", "node-nonce", 1100)
	if err != nil || !ok {
		t.Fatalf("mark revealed: %v %v", ok, err)
	}
	ok, err = st.PairingMarkRevealed(ctx, p.PairingID, "spki-b64", "node-nonce", 1101)
	if err != nil || ok {
		t.Errorf("second reveal changed state: %v %v", ok, err)
	}
	// Mismatches increment and discard at 3.
	for i := 1; i <= 3; i++ {
		mis, disc, err := st.PairingIncrementMismatch(ctx, p.PairingID, int64(1200+i))
		if err != nil {
			t.Fatalf("IncrementMismatch: %v", err)
		}
		if mis != i || disc != (i == 3) {
			t.Errorf("mismatch %d: got %d discarded=%v", i, mis, disc)
		}
	}
	got, _ = st.PairingGet(ctx, p.PairingID)
	if got.Status != PairingDiscarded {
		t.Errorf("status = %s, want discarded", got.Status)
	}
	// A discarded pairing cannot be approved.
	err = st.CreateNodeFromPairing(ctx, ApproveNodeParams{PairingID: p.PairingID, NodeID: "node_01", Name: "n", KeyID: "k1", JKT: "jkt-1", PublicKeySPKI: []byte{1}, Now: 1300})
	if !IsKind(err, KindConflict) {
		t.Errorf("approve discarded = %v, want KindConflict", err)
	}

	// Expiry: committed pairings past expires_at become expired and are not counted.
	p2 := Pairing{PairingID: "pair_02", NodeCommit: "c", NodeNonce: "n", ServerNonce: "s", ServerKeyID: "srv", CreatedAt: 1000, ExpiresAt: 1600}
	if err := st.PairingCreate(ctx, p2); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.PairingCountPending(ctx, 1600); n != 0 {
		t.Errorf("pending at expiry = %d, want 0", n)
	}
	n, err := st.PairingExpireDue(ctx, 1600)
	if err != nil || n != 1 {
		t.Errorf("expire due = %d %v, want 1", n, err)
	}
	got2, _ := st.PairingGet(ctx, "pair_02")
	if got2.Status != PairingExpired {
		t.Errorf("status = %s, want expired", got2.Status)
	}
	if ok, _ := st.PairingMarkRevealed(ctx, "pair_02", "x", "n", 1599); ok {
		t.Errorf("expired pairing revealed")
	}
	if ok, _ := st.PairingDeny(ctx, "pair_02", "admin", 1500); ok {
		t.Errorf("expired pairing denied")
	}
	if _, err := st.PairingGet(ctx, "pair_missing"); !IsKind(err, KindNotFound) {
		t.Errorf("missing pairing error = %v", err)
	}
}

func TestNodeCreationRotationAndKeys(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	p := Pairing{PairingID: "pair_a", NodeCommit: "c", NodeNonce: "n", ServerNonce: "s", ServerKeyID: "srv", CreatedAt: 1000, ExpiresAt: 1600, Name: "desk"}
	if err := st.PairingCreate(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PairingMarkRevealed(ctx, "pair_a", "spki", "n", 1100); err != nil {
		t.Fatal(err)
	}
	params := ApproveNodeParams{PairingID: "pair_a", NodeID: "node_a", Name: "desk", Platform: "windows/amd64", KeyID: "key-1", JKT: "jkt-1", PublicKeySPKI: []byte{0x30, 1}, ApprovedBy: "owner_1", Now: 1200}
	if err := st.CreateNodeFromPairing(ctx, params); err != nil {
		t.Fatalf("CreateNodeFromPairing: %v", err)
	}
	got, err := st.PairingGet(ctx, "pair_a")
	if err != nil || got.Status != PairingApproved || got.NodeID != "node_a" {
		t.Errorf("pairing after approval = %+v %v", got, err)
	}
	principal, err := st.GetPrincipal(ctx, "node_a")
	if err != nil || principal.Kind != "node" || principal.Status != "active" {
		t.Errorf("node principal = %+v %v", principal, err)
	}
	node, err := st.NodeGet(ctx, "node_a")
	if err != nil || node.Name != "desk" || node.Status != "active" || node.VerifiedMajor != 0 || node.VerifiedMinor != 2 {
		t.Errorf("node = %+v %v", node, err)
	}
	ref, err := st.NodeKeyByKeyID(ctx, "key-1")
	if err != nil || ref.NodeID != "node_a" || ref.KeyStatus != "active" || ref.NodeStatus != "active" || ref.JKT != "jkt-1" {
		t.Errorf("node key lookup = %+v %v", ref, err)
	}
	byJKT, err := st.NodeKeyByJKT(ctx, "jkt-1")
	if err != nil || byJKT.NodeID != "node_a" || byJKT.KeyID != "key-1" || byJKT.JKT != "jkt-1" {
		t.Errorf("NodeKeyByJKT = %+v %v", byJKT, err)
	}
	// Binding the same key to another pairing/node is a conflict.
	p2 := Pairing{PairingID: "pair_b", NodeCommit: "c", NodeNonce: "n", ServerNonce: "s", ServerKeyID: "srv", CreatedAt: 1000, ExpiresAt: 1600}
	_ = st.PairingCreate(ctx, p2)
	_, _ = st.PairingMarkRevealed(ctx, "pair_b", "spki", "n", 1100)
	if err := st.CreateNodeFromPairing(ctx, ApproveNodeParams{PairingID: "pair_b", NodeID: "node_b", Name: "desk2", KeyID: "key-1", JKT: "jkt-1", PublicKeySPKI: []byte{0x30, 1}, Now: 1200}); !IsKind(err, KindConflict) {
		t.Errorf("duplicate key binding = %v, want KindConflict", err)
	}
	if err := st.CreateNodeFromPairing(ctx, ApproveNodeParams{PairingID: "pair_b", NodeID: "node_b", Name: "desk2", KeyID: "key-x", JKT: "jkt-1", PublicKeySPKI: []byte{0x30, 1}, Now: 1200}); !IsKind(err, KindConflict) {
		t.Errorf("duplicate jkt binding = %v, want KindConflict", err)
	}
	// Rotate the key; rotating to an existing key id is rejected.
	if err := st.NodeKeyRotate(ctx, "node_a", "jkt-1", "key-2", "jkt-2", []byte{0x30, 2}, 1300); err != nil {
		t.Fatalf("NodeKeyRotate: %v", err)
	}
	if err := st.NodeKeyRotate(ctx, "node_a", "jkt-1", "key-3", "jkt-3", []byte{0x30, 3}, 1301); !IsKind(err, KindConflict) {
		t.Errorf("rotate with stale old key = %v, want KindConflict", err)
	}
	if err := st.NodeKeyRotate(ctx, "node_a", "jkt-2", "key-1", "jkt-1", []byte{0x30, 1}, 1302); !IsKind(err, KindConflict) {
		t.Errorf("rotate to retired key = %v, want KindConflict", err)
	}
	if err := st.NodeKeyRotate(ctx, "node_a", "jkt-2", "key-4", "jkt-1", []byte{0x30, 4}, 1303); !IsKind(err, KindConflict) {
		t.Errorf("rotate to retired jkt = %v, want KindConflict", err)
	}
	keys, err := st.NodeKeyList(ctx, "node_a")
	if err != nil || len(keys) != 2 {
		t.Fatalf("NodeKeyList = %+v %v", keys, err)
	}
	// Only one active key.
	active := 0
	for _, k := range keys {
		if k.KeyStatus == KeyStatusActive {
			active++
			if k.KeyID != "key-2" || k.JKT != "jkt-2" {
				t.Errorf("active key = %s/%s, want key-2/jkt-2", k.KeyID, k.JKT)
			}
		}
	}
	if active != 1 {
		t.Errorf("active keys = %d, want 1", active)
	}
	// Heartbeat flags are one-shot.
	if err := st.NodesSetReloadFlags(ctx, true, true); err != nil {
		t.Fatal(err)
	}
	sec, pro, err := st.NodeHeartbeat(ctx, NodeHeartbeatParams{NodeID: "node_a", Now: 1400, ClearSecurity: true, ClearProtocol: true, Platform: "windows/amd64"})
	if err != nil || !sec || !pro {
		t.Fatalf("heartbeat flags = %v %v %v, want true true", sec, pro, err)
	}
	sec, pro, err = st.NodeHeartbeat(ctx, NodeHeartbeatParams{NodeID: "node_a", Now: 1415, ClearSecurity: true, ClearProtocol: true})
	if err != nil || sec || pro {
		t.Errorf("second heartbeat flags = %v %v %v, want false false", sec, pro, err)
	}
	node, _ = st.NodeGet(ctx, "node_a")
	if node.ConnectionState != "online" || node.LastHeartbeatAt != 1415 || node.Platform != "windows/amd64" {
		t.Errorf("node after heartbeat = %+v", node)
	}
	if err := st.NodeSetVerifiedProtocol(ctx, "node_a", 0, 3, 1); err != nil {
		t.Fatal(err)
	}
	node, _ = st.NodeGet(ctx, "node_a")
	if node.VerifiedMinor != 3 || node.VerifiedPatch != 1 || node.ProtocolMinor != 3 {
		t.Errorf("verified protocol = %+v", node)
	}
}

func TestNodeE2EEGraceAndKillSwitchAndNonces(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	// Seed a node directly for FK integrity.
	if err := st.CreatePrincipal(ctx, Principal{ID: "node_e", Kind: "node", Name: "e", CreatedAt: 1, UpdatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.write.ExecContext(ctx,
		`INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
		 VALUES ('node_e','e',0,2,0,'active',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.NodeE2EEGet(ctx, "node_e"); !IsKind(err, KindNotFound) {
		t.Errorf("missing e2ee row = %v, want KindNotFound", err)
	}
	if err := st.NodeE2EEPut(ctx, NodeE2EE{NodeID: "node_e", PublicKey: []byte{4, 1}, Kid: "kid-1", Suite: "s", Policy: "prefer", Supported: true, UpdatedAt: 1000}, 300); err != nil {
		t.Fatal(err)
	}
	got, err := st.NodeE2EEGet(ctx, "node_e")
	if err != nil || got.Kid != "kid-1" || !got.Supported || got.Policy != "prefer" || got.PreviousKid != "" {
		t.Fatalf("e2ee = %+v %v", got, err)
	}
	// Rotation keeps the previous key with a 300 s expiry.
	if err := st.NodeE2EEPut(ctx, NodeE2EE{NodeID: "node_e", PublicKey: []byte{4, 2}, Kid: "kid-2", Suite: "s", Policy: "require", Supported: true, UpdatedAt: 2000}, 300); err != nil {
		t.Fatal(err)
	}
	got, _ = st.NodeE2EEGet(ctx, "node_e")
	if got.Kid != "kid-2" || got.PreviousKid != "kid-1" || got.PreviousKeyExpiresAt != 2300 || len(got.PreviousKey) != 2 {
		t.Errorf("e2ee rotation = %+v", got)
	}
	// Same kid keeps the grace record.
	if err := st.NodeE2EEPut(ctx, NodeE2EE{NodeID: "node_e", PublicKey: []byte{4, 2}, Kid: "kid-2", Suite: "s", Policy: "require", Supported: true, UpdatedAt: 2100}, 300); err != nil {
		t.Fatal(err)
	}
	got, _ = st.NodeE2EEGet(ctx, "node_e")
	if got.PreviousKid != "kid-1" || got.PreviousKeyExpiresAt != 2300 {
		t.Errorf("e2ee same kid clobbered grace: %+v", got)
	}

	// Kill switch: sync replaces rows; empty verified disabled clears them.
	if err := st.SNPSyncKillSwitch(ctx, []string{"std.fs.*", "std.shell.exec"}, "sha256:abc", 1500); err != nil {
		t.Fatal(err)
	}
	list, err := st.SNPKillSwitchList(ctx)
	if err != nil || len(list) != 2 || list[0] != "std.fs.*" || list[1] != "std.shell.exec" {
		t.Errorf("kill switch = %v %v", list, err)
	}
	if err := st.SNPSyncKillSwitch(ctx, nil, "sha256:def", 1600); err != nil {
		t.Fatal(err)
	}
	if list, _ = st.SNPKillSwitchList(ctx); len(list) != 0 {
		t.Errorf("kill switch after empty sync = %v", list)
	}

	// Bundle state single row upsert.
	if _, err := st.SNPBundleStateGet(ctx); !IsKind(err, KindNotFound) {
		t.Errorf("missing bundle state = %v, want KindNotFound", err)
	}
	bs := SNPBundleState{SpecRelease: "v0.2.0", ProtocolMajor: 0, ProtocolMinor: 2, SpecPatch: 0, BundleSHA256: "sha256:abc", VerifiedAt: 100, PinnedKeyIDsJSON: `["k1","k2"]`, NextServerKeyID: "srv-next"}
	if err := st.SNPBundleStatePut(ctx, bs); err != nil {
		t.Fatal(err)
	}
	bs.VerifiedAt = 200
	if err := st.SNPBundleStatePut(ctx, bs); err != nil {
		t.Fatal(err)
	}
	gotBS, err := st.SNPBundleStateGet(ctx)
	if err != nil || gotBS.VerifiedAt != 200 || gotBS.NextServerKeyID != "srv-next" || gotBS.PinnedKeyIDsJSON != `["k1","k2"]` {
		t.Errorf("bundle state = %+v %v", gotBS, err)
	}

	// Nonces: fresh -> replay -> capacity full (never evicting).
	fresh, full, err := st.UseSNPNonce(ctx, "snp_nonce", "kid", "h1", 1000, 1180, 2)
	if err != nil || !fresh || full {
		t.Fatalf("first nonce: fresh=%v full=%v err=%v", fresh, full, err)
	}
	fresh, _, _ = st.UseSNPNonce(ctx, "snp_nonce", "kid", "h1", 1001, 1181, 2)
	if fresh {
		t.Errorf("replayed nonce reported fresh")
	}
	if f, _, _ := st.UseSNPNonce(ctx, "snp_nonce", "kid", "h2", 1002, 1182, 2); !f {
		t.Errorf("second nonce rejected")
	}
	_, full, err = st.UseSNPNonce(ctx, "snp_nonce", "kid", "h3", 1003, 1183, 2)
	if err != nil || !full {
		t.Errorf("capacity: full=%v err=%v, want full", full, err)
	}
	// After the window expires, expired rows are purged first and the cache accepts again.
	if f, full, err := st.UseSNPNonce(ctx, "snp_nonce", "kid", "h3", 1180, 1360, 2); err != nil || !f || full {
		t.Errorf("after expiry: fresh=%v full=%v err=%v", f, full, err)
	}

	// Revoked key ids.
	if err := st.RevokedKeyIDAdd(ctx, "sha256:dead", "snp_pinned_contract", "compromised", "bundle", "sha256:abc", "v0.2.0", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokedKeyIDAdd(ctx, "sha256:dead", "snp_pinned_contract", "dup", "bundle", "sha256:abc", "v0.2.0", 1001); err != nil {
		t.Fatal(err)
	}
	ids, err := st.RevokedKeyIDsList(ctx)
	if err != nil || len(ids) != 1 || ids[0] != "sha256:dead" {
		t.Errorf("revoked ids = %v %v", ids, err)
	}

}
