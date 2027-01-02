package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/entry/discovery"
	"github.com/SuzumeMCP/server/internal/entry/nodev0"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// TestSuzumeNodeDiscoveryHooksAndKillSwitchWiring checks the PR-10 wiring:
// /node/v0 routes are registered, /.well-known/suzume-node publishes the
// signed_bundle pointer and mirrors the verified bundle's disabled[] kill
// switch (also stored in snp_kill_switch), and a failed reload keeps the
// sticky kill switch.
func TestSuzumeNodeDiscoveryHooksAndKillSwitchWiring(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(dir, store.Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: dir + "/master.key", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	defer kek.Zero()
	if _, err := st.InitKeysAndSecrets(ctx, kek, clock.Now()); err != nil {
		t.Fatal(err)
	}
	keys, err := st.LoadAndVerifyKeys(ctx, kek)
	if err != nil {
		t.Fatal(err)
	}

	// A recovery pin signs the modified bundle served over loopback.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin := snp.PinnedKey{KeyID: "test-release-pin", Alg: "Ed25519", Role: snp.KeyRoleRecovery, PublicKey: pub}

	baseFiles, err := snp.EmbeddedFiles()
	if err != nil {
		t.Fatal(err)
	}
	var proto map[string]any
	if err := json.Unmarshal(baseFiles.Files["protocol.json"], &proto); err != nil {
		t.Fatal(err)
	}
	proto["disabled"] = []any{
		map[string]any{"kind": "operation", "target": "std.fs.*", "reason": "test advisory", "advisory_id": "SNP-SA-2027-001"},
		map[string]any{"kind": "e2ee_suite", "target": snp.E2EESuite},
	}
	protoBytes, _ := json.Marshal(proto)
	sigBytes := ed25519.Sign(priv, protoBytes)
	sum := sha256.Sum256(protoBytes)
	mux := http.NewServeMux()
	mux.HandleFunc("/protocol.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(protoBytes) })
	mux.HandleFunc("/protocol.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(sigBytes) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ref := snp.SignedBundle{
		URL: srv.URL + "/protocol.json", SigURL: srv.URL + "/protocol.json.sig",
		SHA256: "sha256:" + hex.EncodeToString(sum[:]), KeyID: pin.KeyID,
	}
	svc, err := nodes.NewService(nodes.Options{
		Store: st, Clock: clock, KEK: kek, ServerKeys: keys,
		PinnedKeys:      append(snp.EmbeddedPinnedKeys(), pin),
		SignedBundleRef: &ref,
	})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	if err := svc.ReloadSecurity(ctx); err != nil {
		t.Fatalf("ReloadSecurity: %v", err)
	}
	// snp_kill_switch holds both disabled targets.
	ks, err := st.SNPKillSwitchList(ctx)
	if err != nil || len(ks) != 2 || ks[0] != snp.E2EESuite || ks[1] != "std.fs.*" {
		t.Fatalf("snp_kill_switch = %v %v, want [%s std.fs.*]", ks, err, snp.E2EESuite)
	}

	// Build the discovery + nodev0 router exactly as wiring will.
	cfg := config.Default()
	cfg.PublicURL = "https://suzumemcp.example"
	rt := httpapi.NewRouter(httpapi.Options{Config: cfg, Clock: clock})
	err = discovery.Register(rt, discovery.Options{
		Config: cfg,
		Clock:  clock,
		Node: discovery.NodeDiscoveryHooks{
			Snapshot: func() discovery.NodeDiscoverySnapshot {
				return nodeDiscoverySnapshot(cfg, svc)
			},
		},
	})
	if err != nil {
		t.Fatalf("discovery.Register: %v", err)
	}
	if err := nodev0.Register(rt, nodev0.Options{
		Nodes: svc, Clock: clock, ExpectedAuthority: "suzumemcp.example",
	}); err != nil {
		t.Fatalf("nodev0.Register: %v", err)
	}
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/suzume-node", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/suzume-node = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		SignedBundle     map[string]any      `json:"signed_bundle"`
		Disabled         []snp.DisabledEntry `json:"disabled"`
		BaseURL          string              `json:"base_url"`
		Pairing          string              `json:"pairing"`
		ProtocolVersions []string            `json:"protocol_versions"`
		Limits           map[string]any      `json:"limits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("well-known body: %v", err)
	}
	if doc.SignedBundle["key_id"] != pin.KeyID || doc.SignedBundle["sha256"] != ref.SHA256 || doc.SignedBundle["url"] != ref.URL || doc.SignedBundle["sig_url"] != ref.SigURL {
		t.Errorf("signed_bundle = %v", doc.SignedBundle)
	}
	if len(doc.Disabled) != 2 || doc.Disabled[0].Kind != "operation" || doc.Disabled[0].Target != "std.fs.*" ||
		doc.Disabled[0].Reason != "test advisory" || doc.Disabled[0].AdvisoryID != "SNP-SA-2027-001" ||
		doc.Disabled[1].Kind != "e2ee_suite" || doc.Disabled[1].Target != snp.E2EESuite {
		t.Errorf("well-known disabled = %+v, want [{operation std.fs.* ...} {e2ee_suite %s}]", doc.Disabled, snp.E2EESuite)
	}
	if doc.BaseURL != "https://suzumemcp.example/node/v0" {
		t.Errorf("base_url = %s, want https://suzumemcp.example/node/v0", doc.BaseURL)
	}
	if doc.Pairing != discovery.PairingApproval {
		t.Errorf("pairing = %q, want %q", doc.Pairing, discovery.PairingApproval)
	}
	if len(doc.ProtocolVersions) != 1 || doc.ProtocolVersions[0] != "0.2" {
		t.Errorf("protocol_versions = %v, want [\"0.2\"]", doc.ProtocolVersions)
	}
	if doc.Limits["pending_pairing_max"] != float64(128) || doc.Limits["pre_signature_body_max_bytes"] != float64(4096) ||
		doc.Limits["heartbeat_sec"] != float64(15) || doc.Limits["poll_wait_sec"] != float64(30) ||
		doc.Limits["offline_stop_sec"] != float64(45) || doc.Limits["live_rate_limit_per_sec"] != float64(10) {
		t.Errorf("limits = %v", doc.Limits)
	}
	// The /node/v0 routes are registered on the same router.
	routes := strings.Join(rt.Routes(), " ")
	for _, want := range []string{"/node/v0/pair", "/node/v0/pair/{id}/reveal", "/node/v0/pair/{id}", "/node/v0/keys", "/node/v0/e2ee", "/node/v0/ping", "/node/v0/heartbeat"} {
		if !strings.Contains(routes, want) {
			t.Errorf("route %s not registered (routes: %s)", want, routes)
		}
	}
	// The kill switch state does not leak into the unsigned copy: a failed
	// reload leaves both st.snp_kill_switch and the well-known disabled[]
	// unchanged (sticky).
	sigBytes[0] ^= 0x01
	if err := svc.ReloadSecurity(ctx); err == nil {
		t.Errorf("ReloadSecurity with tampered signature succeeded")
	}
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/suzume-node", nil))
	doc.Disabled = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	if len(doc.Disabled) != 2 || doc.Disabled[0].Target != "std.fs.*" || doc.Disabled[1].Target != snp.E2EESuite {
		t.Errorf("disabled after failed reload = %+v, want sticky [std.fs.* %s]", doc.Disabled, snp.E2EESuite)
	}
}
