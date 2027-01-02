package nodes

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

type testEnv struct {
	st    *store.Store
	kek   *svcrypto.KEK
	keys  *store.ActiveKeys
	clock *platform.FakeClock
	svc   *Service
}

func newTestEnv(t *testing.T, mutate func(*Options)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(dir, store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	kekPath := dir + "/master.key"
	kek, _, err := svcrypto.LoadOrCreateKEK(svcrypto.KEKOptions{Path: kekPath, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	if _, err := st.InitKeysAndSecrets(ctx, kek, clock.Now()); err != nil {
		t.Fatalf("InitKeysAndSecrets: %v", err)
	}
	keys, err := st.LoadAndVerifyKeys(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifyKeys: %v", err)
	}
	opts := Options{Store: st, Clock: clock, KEK: kek, ServerKeys: keys}
	if mutate != nil {
		mutate(&opts)
	}
	svc, err := NewService(opts)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return &testEnv{st: st, kek: kek, keys: keys, clock: clock, svc: svc}
}

// nodeKeyID is node_keys.key_id = 'sha256:' + hex(sha256(SPKI DER))
// (plan §2.3.4, Q4 A): the internal database key id, never the wire keyid.
func nodeKeyID(t *testing.T, jwk svcrypto.JWK) string {
	t.Helper()
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := svcrypto.MarshalP256SPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	return svcrypto.KeyIDFromSPKI(spki)
}

// nodeKeyJKT independently computes the RFC 7638 JWK thumbprint (unpadded
// base64url SHA-256 of {"crv","kty","x","y"} in lexicographic order) that
// is the SNP v0.2.0 HTTP-signature wire keyid (node_keys.jkt).
func nodeKeyJKT(t *testing.T, jwk svcrypto.JWK) string {
	t.Helper()
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		t.Fatalf("jwk = %+v, want EC P-256", jwk)
	}
	canonical := `{"crv":"` + jwk.Crv + `","kty":"` + jwk.Kty + `","x":"` + jwk.X + `","y":"` + jwk.Y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newNodeKey(t *testing.T) (*ecdsa.PrivateKey, svcrypto.JWK, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := svcrypto.JWKFromP256(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, jwk, nodeKeyJKT(t, jwk)
}

func newNonce(t *testing.T) string {
	t.Helper()
	n, err := platform.NewNonce(32)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *testEnv) pairAndReveal(t *testing.T, name string) (pairingID string, nodePriv *ecdsa.PrivateKey, nodeJWK svcrypto.JWK, nodeNonce string, serverNonce string) {
	t.Helper()
	ctx := context.Background()
	nodePriv, nodeJWK, _ = newNodeKey(t)
	nodeNonce = newNonce(t)
	commit, err := NodeCommit(nodeJWK, nodeNonce)
	if err != nil {
		t.Fatal(err)
	}
	resp, pe := e.svc.Pair(ctx, PairRequest{Name: name, Platform: "windows/amd64", Software: "suzume-node/0.2.0", ProtocolVersions: []string{"0.2"}, NodeCommit: commit})
	if pe != nil {
		t.Fatalf("Pair: %v", pe)
	}
	if re := e.svc.Reveal(ctx, resp.PairingID, nodeJWK, nodeNonce); re != nil {
		t.Fatalf("Reveal: %v", re)
	}
	return resp.PairingID, nodePriv, nodeJWK, nodeNonce, resp.ServerNonce
}

func (e *testEnv) approvedNode(t *testing.T, name string) (nodeID string, nodeJWK svcrypto.JWK, keyID string) {
	t.Helper()
	pairingID, _, nodeJWK, nodeNonce, serverNonce := e.pairAndReveal(t, name)
	code, err := ConfirmationCode(pairingID, nodeJWK, nodeNonce, e.svc.ServerKeyJWK(), serverNonce)
	if err != nil {
		t.Fatal(err)
	}
	res, ae := e.svc.Approve(context.Background(), pairingID, code, "owner_test")
	if ae != nil {
		t.Fatalf("Approve: %v", ae)
	}
	keyID = nodeKeyJKT(t, nodeJWK)
	return res.NodeID, nodeJWK, keyID
}

func TestConfirmationCodeKnownVectorAndNormalization(t *testing.T) {
	// Independently computed (Python EC arithmetic + JCS + SHA-256) vector:
	// node_key = P-256 generator, server_key = 2*G.
	nodeJWK := svcrypto.JWK{Kty: "EC", Crv: "P-256",
		X: "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", Y: "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}
	serverJWK := svcrypto.JWK{Kty: "EC", Crv: "P-256",
		X: "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg", Y: "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E"}
	code, err := ConfirmationCode("pair_01JABCDEF0123456789ABCDEFGH", nodeJWK,
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", serverJWK,
		"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	if code != "4GNE-JMS0" {
		t.Errorf("confirmation code = %s, want 4GNE-JMS0", code)
	}
	if len(code) != 9 || code[4] != '-' {
		t.Errorf("format = %q, want XXXX-XXXX", code)
	}
	// Normalization: lowercase, missing hyphen, I/L->1, O->0.
	for in, want := range map[string]string{
		"4gnejms0": "4GNEJMS0", " 4GNE-JMS0 ": "4GNEJMS0", "4gne jms0": "4GNEJMS0",
		"ILO0-0000": "11000000", "iloo-oooo": "11000000",
	} {
		got, ok := NormalizeConfirmationCode(in)
		if !ok || got != want {
			t.Errorf("NormalizeConfirmationCode(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "4GNE-JMS", "4GNE-JMS00", "4GNE-JMSU", "4GNE-JMS!"} {
		if _, ok := NormalizeConfirmationCode(bad); ok {
			t.Errorf("NormalizeConfirmationCode(%q) accepted", bad)
		}
	}
	// NodeCommit is deterministic unpadded base64url of 32 bytes.
	c1, err := NodeCommit(nodeJWK, "nonce")
	if err != nil || c1 != c2(t, nodeJWK, "nonce") {
		t.Errorf("NodeCommit not deterministic: %v %s", err, c1)
	}
	if raw, derr := base64.RawURLEncoding.DecodeString(c1); derr != nil || len(raw) != 32 || len(c1) != 43 {
		t.Errorf("NodeCommit is not 43-char unpadded base64url of 32 bytes")
	}
}

func c2(t *testing.T, jwk svcrypto.JWK, nonce string) string {
	t.Helper()
	v, err := NodeCommit(jwk, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStartupVerificationFailClosedAndKeyPersistence(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	b := env.svc.Bundle()
	if b == nil || b.ProtocolVersionString() != "0.2.0" || b.SignedByKeyID != snp.EmbeddedReleaseKeyID {
		t.Fatalf("bundle = %+v", b)
	}
	bs, err := env.st.SNPBundleStateGet(ctx)
	if err != nil || bs.BundleSHA256 != snp.ReleaseProtocolSHA256 || bs.ProtocolMinor != 2 || bs.SpecRelease != "v0.2.0" {
		t.Errorf("bundle state = %+v %v", bs, err)
	}
	if !strings.Contains(bs.PinnedKeyIDsJSON, snp.EmbeddedReleaseKeyID) {
		t.Errorf("pinned_key_ids = %s", bs.PinnedKeyIDsJSON)
	}
	// The server SNP signing key was created once and is persisted.
	keyID, priv := env.svc.ServerKey()
	if priv == nil || keyID == "" {
		t.Fatalf("server signing key missing")
	}
	if _, e := env.svc.LookupNodeKey(ctx, keyID); e != nil {
		t.Errorf("LookupNodeKey: %v", e)
	}
	// Second NewService (restart) reuses the same server key -> key id stable.
	svc2, err := NewService(Options{Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: env.keys})
	if err != nil {
		t.Fatalf("second NewService: %v", err)
	}
	if id2, _ := svc2.ServerKey(); id2 != keyID {
		t.Errorf("server key id changed across restart: %s -> %s", keyID, id2)
	}

	// Fail-closed 1: no pinned key at all -> startup refused.
	if _, err := NewService(Options{Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: env.keys, PinnedKeys: []snp.PinnedKey{}}); err == nil {
		t.Errorf("startup succeeded with no pinned key")
	}
	// Fail-closed 2: the signing key is in revoked_key_ids.
	if _, err := NewService(Options{Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: env.keys, ExtraRevokedKeyIDs: []string{snp.EmbeddedReleaseKeyID}}); err == nil {
		t.Errorf("startup succeeded with the release key revoked")
	}
	// Fail-closed 3: the persisted SNP server signing key cannot be decrypted
	// with a different KEK -> startup refused (never regenerated).
	otherKEK, _, err := svcrypto.LoadOrCreateKEK(svcrypto.KEKOptions{Path: t.TempDir() + "/other.key", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK(other): %v", err)
	}
	defer otherKEK.Zero()
	if _, err := NewService(Options{Store: env.st, Clock: env.clock, KEK: otherKEK, ServerKeys: env.keys}); err == nil {
		t.Errorf("startup with the wrong KEK succeeded (SNP signing key would be undecryptable)")
	}
	// The failed startup must not have created or replaced any key: the
	// original key id still loads.
	svc3, err := NewService(Options{Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: env.keys})
	if err != nil {
		t.Fatalf("NewService after failed attempt: %v", err)
	}
	if id3, _ := svc3.ServerKey(); id3 != keyID {
		t.Errorf("server key id changed after failed startup: %s -> %s", keyID, id3)
	}
}

// TestNodeKeyIDIsSHA256SPKI pins Q4 A + the wire keyid rule: node_keys.key_id
// is 'sha256:' + hex(sha256(SPKI DER)) (plan §2.3.4) while node_keys.jkt is the
// RFC 7638 thumbprint (SNP v0.2.0 §4 HTTP-signature keyid).
func TestNodeKeyIDIsSHA256SPKI(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nodeID, nodeJWK, wireJKT := env.approvedNode(t, "q4-node")
	pub, err := nodeJWK.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := svcrypto.MarshalP256SPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	wantKeyID := svcrypto.KeyIDFromSPKI(spki)
	if !strings.HasPrefix(wantKeyID, "sha256:") || len(wantKeyID) != len("sha256:")+64 {
		t.Fatalf("SPKI key id = %q, want sha256:<64 hex>", wantKeyID)
	}
	wantJKT := nodeKeyJKT(t, nodeJWK)
	if wireJKT != wantJKT {
		t.Fatalf("wire keyid = %q, independent RFC 7638 thumbprint = %q", wireJKT, wantJKT)
	}
	if got, _ := nodeJWK.Thumbprint(); got != wantJKT {
		t.Fatalf("JWK.Thumbprint() = %q, independent = %q", got, wantJKT)
	}
	if raw, derr := base64.RawURLEncoding.DecodeString(wantJKT); derr != nil || len(raw) != 32 || len(wantJKT) != 43 {
		t.Fatalf("thumbprint %q is not 43-char unpadded base64url of 32 bytes", wantJKT)
	}
	if wantJKT == wantKeyID {
		t.Fatalf("RFC 7638 thumbprint equals the sha256 SPKI key id")
	}
	ref, err := env.st.NodeKeyByKeyID(ctx, wantKeyID)
	if err != nil || ref.NodeID != nodeID || string(ref.PublicKey) != string(spki) || ref.KeyID != wantKeyID || ref.JKT != wantJKT {
		t.Fatalf("NodeKeyByKeyID(%q) = %+v err=%v", wantKeyID, ref, err)
	}
	byJKT, err := env.st.NodeKeyByJKT(ctx, wantJKT)
	if err != nil || byJKT.NodeID != nodeID || byJKT.KeyID != wantKeyID || byJKT.JKT != wantJKT {
		t.Fatalf("NodeKeyByJKT(%q) = %+v err=%v", wantJKT, byJKT, err)
	}
	// The wire keyid resolves the active key only when it is the RFC 7638
	// thumbprint; the sha256:hex(SPKI) key id is rejected as unknown.
	if pub, e := env.svc.LookupNodeKey(ctx, wantJKT); e != nil || pub == nil {
		t.Errorf("LookupNodeKey(thumbprint) = %v, want the node key", e)
	}
	if pub, e := env.svc.LookupNodeKey(ctx, wantKeyID); e != nil || pub != nil {
		t.Errorf("LookupNodeKey(sha256 SPKI key id) = (%v, %v), want (nil, nil)", pub, e)
	}
	if _, _, e := env.svc.NodeIdentityForKey(ctx, wantKeyID); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("NodeIdentityForKey(sha256 SPKI key id) = %v, want NP_AUT201", e)
	}
	if _, _, e := env.svc.NodeIdentityForKey(ctx, wantJKT); e != nil {
		t.Errorf("NodeIdentityForKey(thumbprint) = %v", e)
	}
}

func TestPairingCommitRevealApproveFlow(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	pairingID, nodePriv, nodeJWK, nodeNonce, serverNonce := env.pairAndReveal(t, "desk-pc")
	_ = nodePriv

	// PairingKey resolves the revealed node_key for the matching RFC 7638
	// thumbprint keyid only; the sha256 SPKI key id is rejected.
	thumb := nodeKeyJKT(t, nodeJWK)
	if pub, e := env.svc.PairingKey(ctx, pairingID, thumb); e != nil || pub == nil || pub.X.Cmp(nodePriv.PublicKey.X) != 0 {
		t.Errorf("PairingKey matching = %v", e)
	}
	if _, e := env.svc.PairingKey(ctx, pairingID, nodeKeyID(t, nodeJWK)); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("PairingKey(sha256 SPKI key id) = %v, want NP_AUT201", e)
	}
	otherThumb := func() string { _, _, id := newNodeKey(t); return id }()
	if _, e := env.svc.PairingKey(ctx, pairingID, otherThumb); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("PairingKey wrong keyid = %v, want NP_AUT201", e)
	}
	// Ordering rule from the user side too: BindingNode not generated yet.
	st, e := env.svc.Poll(ctx, pairingID)
	if e != nil || st.Status != "pending" || st.NodeID != "" {
		t.Fatalf("Poll pending = %+v %v", st, e)
	}
	// Idempotent reveal replay does not change state or reset anything.
	if re := env.svc.Reveal(ctx, pairingID, nodeJWK, nodeNonce); re != nil {
		t.Errorf("idempotent reveal replay: %v", re)
	}
	// Confirmation code from the server's real key & nonces.
	serverJWK := env.svc.ServerKeyJWK()
	code, err := ConfirmationCode(pairingID, nodeJWK, nodeNonce, serverJWK, serverNonce)
	if err != nil {
		t.Fatal(err)
	}
	if _, ae := env.svc.Approve(ctx, pairingID, "0000-0000", "owner_1"); ae == nil || ae.Code != "NP_AUT205" {
		t.Fatalf("wrong code = %v, want NP_AUT205", ae)
	}
	// A wrong attempt must not reset the reveal counter or expire the pairing.
	st2, _ := env.svc.Poll(ctx, pairingID)
	if st2 == nil || st2.Status != "pending" {
		t.Errorf("pairing after one mismatch = %+v", st2)
	}
	res, ae := env.svc.Approve(ctx, pairingID, strings.ToLower(code[:4])+strings.ToLower(code[4:]), "owner_1")
	if ae != nil {
		t.Fatalf("Approve with right code: %v", ae)
	}
	st3, e := env.svc.Poll(ctx, pairingID)
	if e != nil || st3.Status != "approved" || st3.NodeID != res.NodeID || !strings.HasPrefix(st3.NodeID, "node_") {
		t.Fatalf("Poll approved = %+v %v (res %+v)", st3, e, res)
	}
	node, err := env.st.NodeGet(ctx, res.NodeID)
	if err != nil || node.Name != "desk-pc" || node.Status != "active" {
		t.Errorf("node after approval = %+v %v", node, err)
	}
	if node.VerifiedMajor != 0 || node.VerifiedMinor != 2 {
		t.Errorf("verified protocol = %d.%d.%d", node.VerifiedMajor, node.VerifiedMinor, node.VerifiedPatch)
	}
	pub, e := env.svc.LookupNodeKey(ctx, thumb)
	if e != nil || pub == nil || pub.X.Cmp(nodePriv.PublicKey.X) != 0 {
		t.Errorf("LookupNodeKey after approval = %v", e)
	}
	// Terminal pairing: reveal/approve afterwards answer 410 AUT206 / 409.
	if re := env.svc.Reveal(ctx, pairingID, nodeJWK, nodeNonce); re == nil || re.Code != "NP_AUT206" {
		t.Errorf("reveal after approval = %v, want NP_AUT206", re)
	}
	if _, ae := env.svc.Approve(ctx, pairingID, code, "owner_1"); ae == nil || ae.Code != "NP_TRN107" {
		t.Errorf("second approve = %v, want NP_TRN107", ae)
	}

	// Three mismatches discard the pairing.
	p2, _, jwk2, nonce2, _ := env.pairAndReveal(t, "laptop")
	for i := 1; i <= 3; i++ {
		_, ae := env.svc.Approve(ctx, p2, "ZZZZ-ZZZZ", "owner_1")
		if ae == nil {
			t.Fatalf("mismatch %d returned nil", i)
		}
		want := "NP_AUT205"
		if i == 3 {
			want = "NP_AUT206"
		}
		if ae.Code != want {
			t.Errorf("mismatch %d code = %s, want %s", i, ae.Code, want)
		}
	}
	if _, e := env.svc.Poll(ctx, p2); e == nil || e.Code != "NP_AUT206" {
		t.Errorf("Poll discarded = %v, want NP_AUT206", e)
	}
	code2, _ := ConfirmationCode(p2, jwk2, nonce2, serverJWK, serverNonce)
	if _, ae := env.svc.Approve(ctx, p2, code2, "owner_1"); ae == nil || ae.Code != "NP_AUT206" {
		t.Errorf("Approve discarded = %v, want NP_AUT206", ae)
	}
	// Reveal mismatch discards immediately.
	p3, _, nonce3 := func() (string, svcrypto.JWK, string) {
		np, j, _ := newNodeKey(t)
		nn := newNonce(t)
		c, _ := NodeCommit(j, nn)
		resp, pe := env.svc.Pair(ctx, PairRequest{Name: "x", ProtocolVersions: []string{"0.2"}, NodeCommit: c})
		if pe != nil {
			t.Fatalf("Pair3: %v", pe)
		}
		_ = np
		return resp.PairingID, j, nn
	}()
	_, wrongJWK, _ := newNodeKey(t)
	if re := env.svc.Reveal(ctx, p3, wrongJWK, nonce3); re == nil || re.Code != "NP_AUT206" {
		t.Errorf("reveal wrong key = %v, want NP_AUT206", re)
	}
	if _, e := env.svc.Poll(ctx, p3); e == nil || e.Code != "NP_AUT206" {
		t.Errorf("Poll after reveal mismatch = %v, want NP_AUT206", e)
	}
	// Pre-reveal GET /pair/{id} -> PairingKey 401 AUT201.
	p4, jwk4, _ := func() (string, svcrypto.JWK, string) {
		_, j, _ := newNodeKey(t)
		nn := newNonce(t)
		c, _ := NodeCommit(j, nn)
		resp, pe := env.svc.Pair(ctx, PairRequest{Name: "y", ProtocolVersions: []string{"0.2"}, NodeCommit: c})
		if pe != nil {
			t.Fatalf("Pair4: %v", pe)
		}
		return resp.PairingID, j, nn
	}()
	t4 := nodeKeyJKT(t, jwk4)
	if _, e := env.svc.PairingKey(ctx, p4, t4); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("pre-reveal PairingKey = %v, want NP_AUT201", e)
	}
	if _, e := env.svc.Poll(ctx, p4); e != nil {
		t.Errorf("pre-reveal Poll: %v", e)
	}

	// 600 s expiry: Poll/reveal/approve answer 410 AUT206.
	p5, jwk5, nonce5, serverNonce5 := func() (string, svcrypto.JWK, string, string) {
		_, j, _ := newNodeKey(t)
		nn := newNonce(t)
		c, _ := NodeCommit(j, nn)
		resp, pe := env.svc.Pair(ctx, PairRequest{Name: "z", ProtocolVersions: []string{"0.2"}, NodeCommit: c})
		if pe != nil {
			t.Fatalf("Pair5: %v", pe)
		}
		if re := env.svc.Reveal(ctx, resp.PairingID, j, nn); re != nil {
			t.Fatalf("Reveal5: %v", re)
		}
		return resp.PairingID, j, nn, resp.ServerNonce
	}()
	env.clock.Advance(600 * time.Second)
	if _, e := env.svc.Poll(ctx, p5); e == nil || e.Code != "NP_AUT206" || e.HTTPStatus != http.StatusGone {
		t.Errorf("expired Poll = %v, want 410 NP_AUT206", e)
	}
	code5, _ := ConfirmationCode(p5, jwk5, nonce5, serverJWK, serverNonce5)
	if _, ae := env.svc.Approve(ctx, p5, code5, "owner_1"); ae == nil || ae.Code != "NP_AUT206" || ae.HTTPStatus != http.StatusGone {
		t.Errorf("expired Approve = %v, want 410 NP_AUT206", ae)
	}
	if re := env.svc.Reveal(ctx, p5, jwk5, nonce5); re == nil || re.Code != "NP_AUT206" {
		t.Errorf("expired Reveal = %v, want NP_AUT206", re)
	}
}

func TestPairRequestValidationAndQueueCap(t *testing.T) {
	env := newTestEnv(t, func(o *Options) { o.PendingPairingMax = 2 })
	ctx := context.Background()
	_, jwk, _ := newNodeKey(t)
	nonce := newNonce(t)
	commit, _ := NodeCommit(jwk, nonce)
	mk := func(name string) PairRequest {
		return PairRequest{Name: name, ProtocolVersions: []string{"0.2"}, NodeCommit: commit}
	}
	for name, req := range map[string]PairRequest{
		"empty name":   mk(""),
		"long name":    mk(strings.Repeat("あ", 65)),
		"control char": mk("bad\x01name"),
		"bad commit":   {Name: "a", ProtocolVersions: []string{"0.2"}, NodeCommit: "not-base64!"},
		"no versions":  {Name: "a", NodeCommit: commit},
		"bad version":  {Name: "a", ProtocolVersions: []string{"x"}, NodeCommit: commit},
	} {
		if _, e := env.svc.Pair(ctx, req); e == nil || e.Code != "NP_TRN101" {
			t.Errorf("%s: error = %v, want NP_TRN101", name, e)
		}
	}
	if _, e := env.svc.Pair(ctx, PairRequest{Name: "a", ProtocolVersions: []string{"0.1"}, NodeCommit: commit}); e == nil || e.Code != "NP_TRN105" {
		t.Errorf("protocol 0.1 = %v, want NP_TRN105", e)
	}
	// 0.3 is accepted as a compatible offer only if 0.2 is also offered; 0.3 alone has no overlap.
	if _, e := env.svc.Pair(ctx, PairRequest{Name: "a", ProtocolVersions: []string{"0.3"}, NodeCommit: commit}); e == nil || e.Code != "NP_TRN105" {
		t.Errorf("protocol 0.3 only = %v, want NP_TRN105", e)
	}
	if _, e := env.svc.Pair(ctx, PairRequest{Name: "a", ProtocolVersions: []string{"0.3", "0.2"}, NodeCommit: commit, Tags: []string{"office"}, Host: "h1", Software: "suzume-node/0.2.0", Platform: "windows/amd64"}); e != nil {
		t.Fatalf("valid pair with 0.2 among versions: %v", e)
	}
	// Queue cap of 2: third pending pairing -> 429 NP_SYS801.
	if _, e := env.svc.Pair(ctx, mk("b")); e != nil {
		t.Fatalf("second pair: %v", e)
	}
	if _, e := env.svc.Pair(ctx, mk("c")); e == nil || e.Code != "NP_SYS801" || e.HTTPStatus != http.StatusTooManyRequests {
		t.Errorf("queue full = %v, want 429 NP_SYS801", e)
	}
	// After expiry the slots free up.
	env.clock.Advance(601 * time.Second)
	if _, e := env.svc.Pair(ctx, mk("c")); e != nil {
		t.Errorf("pair after expiry: %v", e)
	}
	// pairing: closed -> 403 NP_AUT205.
	closed := newTestEnv(t, func(o *Options) { o.PairingClosed = true })
	if _, e := closed.svc.Pair(ctx, mk("a")); e == nil || e.Code != "NP_AUT205" || e.HTTPStatus != http.StatusForbidden {
		t.Errorf("closed pairing = %v, want 403 NP_AUT205", e)
	}
}

func TestKeyRotationAndProtocolDowngrade(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nodeID, nodeJWK, keyID := env.approvedNode(t, "desk")
	info := env.svc.KeysInfo()
	if info.NextServerKey != nil {
		t.Errorf("next_server_key = %+v, want nil", info.NextServerKey)
	}
	if info.ServerKey != env.svc.ServerKeyJWK() {
		t.Errorf("KeysInfo server_key mismatch")
	}
	// Rotate to a new key.
	_, newJWK, newID := newNodeKey(t)
	if e := env.svc.RotateNodeKey(ctx, nodeID, keyID, newJWK); e != nil {
		t.Fatalf("RotateNodeKey: %v", e)
	}
	if pub, e := env.svc.LookupNodeKey(ctx, newID); e != nil || pub == nil {
		t.Errorf("new key lookup = %v", e)
	}
	if _, e := env.svc.LookupNodeKey(ctx, keyID); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("old key lookup = %v, want NP_AUT201", e)
	}
	// Rotating to the same key or to a key bound elsewhere is 409 NP_TRN107.
	if e := env.svc.RotateNodeKey(ctx, nodeID, newID, newJWK); e == nil || e.Code != "NP_TRN107" {
		t.Errorf("rotate to identical key = %v, want NP_TRN107", e)
	}
	otherNode, _, otherID := env.approvedNode(t, "other")
	_ = otherNode
	_, otherJWK, otherThumb := newNodeKey(t)
	_ = otherJWK
	// Binding another node's active key fails with TRN107.
	keyOfOther, _ := env.st.NodeKeyByJKT(ctx, otherID)
	_ = keyOfOther
	if e := env.svc.RotateNodeKey(ctx, nodeID, newID, func() svcrypto.JWK {
		k, _ := env.st.NodeKeyByJKT(ctx, otherID)
		pub, _ := svcrypto.ParseP256SPKI(k.PublicKey)
		j, _ := svcrypto.JWKFromP256(pub)
		return j
	}()); e == nil || e.Code != "NP_TRN107" {
		t.Errorf("rotate to another node's key = %v, want NP_TRN107", e)
	}
	_ = otherThumb
	// Revoked node cannot rotate.
	if err := env.st.NodeRevoke(ctx, otherNode, "test", env.clock.Now().Unix()); err != nil {
		t.Fatalf("NodeRevoke: %v", err)
	}
	if _, e := env.svc.LookupNodeKey(ctx, otherID); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("revoked node key lookup = %v, want NP_AUT201", e)
	}
	_, rj, _ := newNodeKey(t)
	if e := env.svc.RotateNodeKey(ctx, otherNode, otherID, rj); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("rotate revoked node = %v, want NP_AUT201", e)
	}
	_ = nodeJWK

	// Node-Protocol acceptance: 0.2 verified, 0.3 upgrade, downgrade refused.
	if e := env.svc.AcceptNodeProtocol(ctx, nodeID, "0.2"); e != nil {
		t.Errorf("AcceptNodeProtocol 0.2: %v", e)
	}
	if e := env.svc.AcceptNodeProtocol(ctx, nodeID, "0.1"); e == nil || e.Code != "NP_TRN105" {
		t.Errorf("AcceptNodeProtocol 0.1 = %v, want NP_TRN105", e)
	}
	if e := env.svc.AcceptNodeProtocol(ctx, nodeID, "1.0"); e == nil || e.Code != "NP_TRN105" {
		t.Errorf("AcceptNodeProtocol 1.0 = %v, want NP_TRN105", e)
	}
	if e := env.svc.AcceptNodeProtocol(ctx, nodeID, "0.3"); e != nil {
		t.Errorf("AcceptNodeProtocol 0.3 upgrade: %v", e)
	}
	n, _ := env.st.NodeGet(ctx, nodeID)
	if n.VerifiedMajor != 0 || n.VerifiedMinor != 3 {
		t.Errorf("verified = %d.%d.%d, want 0.3.0", n.VerifiedMajor, n.VerifiedMinor, n.VerifiedPatch)
	}
	if e := env.svc.AcceptNodeProtocol(ctx, nodeID, "0.2"); e == nil || e.Code != "NP_TRN105" {
		t.Errorf("protocol downgrade = %v, want NP_TRN105", e)
	}
	if e := env.svc.AcceptNodeProtocol(ctx, nodeID, "garbage"); e == nil || e.Code != "NP_TRN105" {
		t.Errorf("malformed protocol = %v, want NP_TRN105", e)
	}
	n, _ = env.st.NodeGet(ctx, nodeID)
	if n.VerifiedMinor != 3 {
		t.Errorf("downgrade changed verified protocol to %+v", n)
	}
}

func TestE2EENegotiationPoliciesAndGrace(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, nil) // server policy prefer
	nodeID, _, _ := env.approvedNode(t, "desk")
	// Before any PUT: node unsupported/off, server prefer -> plaintext.
	resp, e := env.svc.GetE2EE(ctx, nodeID)
	if e != nil || resp.Mode != "plaintext" || resp.Error != nil || !resp.Server.Supported || resp.Server.Policy != "prefer" || resp.Server.E2EEKey == nil {
		t.Fatalf("GetE2EE initial = %+v %v", resp, e)
	}
	if resp.Server.E2EEKey.Kty != "EC" || resp.Server.E2EEKey.Crv != "P-256" {
		t.Errorf("server e2ee_key = %+v", resp.Server.E2EEKey)
	}
	serverKid, _, _, _ := env.svc.ServerE2EEKey()
	if kid, _ := resp.Server.E2EEKey.Thumbprint(); kid != serverKid {
		t.Errorf("server e2ee kid = %s, want %s", kid, serverKid)
	}

	// Node declares supported + prefer + key -> e2ee.
	nodePriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	nodeJWK, _ := svcrypto.JWKFromUncompressedP256(nodePriv.PublicKey().Bytes())
	resp, e = env.svc.PutE2EE(ctx, nodeID, E2EEPutRequest{Supported: true, Policy: "prefer", E2EEKey: &nodeJWK})
	if e != nil || resp.Mode != snp.ModeE2EE || resp.Error != nil {
		t.Fatalf("PutE2EE prefer = %+v %v", resp, e)
	}
	// Node with supported=true, policy=off -> plaintext.
	resp, e = env.svc.PutE2EE(ctx, nodeID, E2EEPutRequest{Supported: true, Policy: "off"})
	if e != nil || resp.Mode != snp.ModePlaintext {
		t.Errorf("PutE2EE off = %+v %v", resp, e)
	}
	// Node unsupported -> plaintext.
	resp, e = env.svc.PutE2EE(ctx, nodeID, E2EEPutRequest{Supported: false, Policy: "off"})
	if e != nil || resp.Mode != snp.ModePlaintext {
		t.Errorf("PutE2EE unsupported = %+v %v", resp, e)
	}
	// Invalid requests.
	for name, req := range map[string]E2EEPutRequest{
		"prefer without supported": {Supported: false, Policy: "prefer"},
		"unknown policy":           {Supported: true, Policy: "always"},
		"supported without key":    {Supported: true, Policy: "prefer"},
		"bad key":                  {Supported: true, Policy: "prefer", E2EEKey: &svcrypto.JWK{Kty: "EC", Crv: "P-256", X: "a", Y: "b"}},
	} {
		if _, e := env.svc.PutE2EE(ctx, nodeID, req); e == nil || e.Code != "NP_TRN101" {
			t.Errorf("%s: %v, want NP_TRN101", name, e)
		}
	}
	// Restore e2ee with a new key: the previous kid is kept for the 300 s grace.
	_ = resp
	_, e = env.svc.PutE2EE(ctx, nodeID, E2EEPutRequest{Supported: true, Policy: "prefer", E2EEKey: &nodeJWK})
	if e != nil {
		t.Fatal(e)
	}
	nodePriv2, _ := ecdh.P256().GenerateKey(rand.Reader)
	nodeJWK2, _ := svcrypto.JWKFromUncompressedP256(nodePriv2.PublicKey().Bytes())
	resp, e = env.svc.PutE2EE(ctx, nodeID, E2EEPutRequest{Supported: true, Policy: "prefer", E2EEKey: &nodeJWK2})
	if e != nil || resp.Mode != snp.ModeE2EE {
		t.Fatalf("PutE2EE rotation = %+v %v", resp, e)
	}
	row, _ := env.st.NodeE2EEGet(ctx, nodeID)
	oldKid, _ := nodeJWK.Thumbprint()
	if row.PreviousKid != oldKid || row.PreviousKeyExpiresAt != env.clock.Now().Unix()+300 {
		t.Errorf("grace record = %+v", row)
	}
	// PeerStates exposes both keys for the entry layer.
	server, node, keys, _, e := env.svc.PeerStates(ctx, nodeID)
	newKid, _ := nodeJWK2.Thumbprint()
	if e != nil || server.Policy != "prefer" || node.Policy != "prefer" || keys.NodeKid != newKid || keys.NodePrevKid != oldKid || keys.ServerKid != serverKid {
		t.Errorf("PeerStates = %+v %+v %+v %v", server, node, keys, e)
	}

	// Server policy require: off(true) -> blocked CRP301, unsupported -> blocked CRP302.
	reqEnv := newTestEnv(t, func(o *Options) { o.E2EEPolicy = snp.PolicyRequire })
	reqNode, _, _ := reqEnv.approvedNode(t, "desk")
	if resp, e := reqEnv.svc.GetE2EE(ctx, reqNode); e != nil || resp.Mode != snp.ModeBlocked || resp.Error == nil || *resp.Error != "NP_CRP302" {
		t.Errorf("require initial GET = %+v %v", resp, e)
	}
	if resp, e := reqEnv.svc.PutE2EE(ctx, reqNode, E2EEPutRequest{Supported: false, Policy: "off"}); e != nil || resp.Mode != snp.ModeBlocked || *resp.Error != "NP_CRP302" {
		t.Errorf("require x unsupported = %+v %v", resp, e)
	}
	if resp, e := reqEnv.svc.PutE2EE(ctx, reqNode, E2EEPutRequest{Supported: true, Policy: "off"}); e != nil || resp.Mode != snp.ModeBlocked || *resp.Error != "NP_CRP301" {
		t.Errorf("require x off = %+v %v", resp, e)
	}
	if resp, e := reqEnv.svc.PutE2EE(ctx, reqNode, E2EEPutRequest{Supported: true, Policy: "prefer", E2EEKey: &nodeJWK}); e != nil || resp.Mode != snp.ModeE2EE || resp.Error != nil {
		t.Errorf("require x prefer = %+v %v", resp, e)
	}
	// Server policy off: always plaintext unless the Node requires.
	offEnv := newTestEnv(t, func(o *Options) { o.E2EEPolicy = snp.PolicyOff })
	offNode, _, _ := offEnv.approvedNode(t, "desk")
	if resp, e := offEnv.svc.PutE2EE(ctx, offNode, E2EEPutRequest{Supported: true, Policy: "prefer", E2EEKey: &nodeJWK}); e != nil || resp.Mode != snp.ModePlaintext {
		t.Errorf("off x prefer = %+v %v", resp, e)
	}
	if resp, e := offEnv.svc.PutE2EE(ctx, offNode, E2EEPutRequest{Supported: true, Policy: "require", E2EEKey: &nodeJWK}); e != nil || resp.Mode != snp.ModeBlocked || *resp.Error != "NP_CRP301" {
		t.Errorf("off x require = %+v %v", resp, e)
	}
}

func TestHeartbeatFlagsAndSecurityReload(t *testing.T) {
	ctx := context.Background()
	// A test release pin signs the modified bundles served on loopback.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testPin := snp.PinnedKey{KeyID: "test-release-pin", Alg: "Ed25519", Role: snp.KeyRoleRecovery, PublicKey: pub}
	env := newTestEnv(t, func(o *Options) {
		o.PinnedKeys = append(snp.EmbeddedPinnedKeys(), testPin)
	})
	nodeID, _, _ := env.approvedNode(t, "desk")

	hb, e := env.svc.Heartbeat(ctx, nodeID, HeartbeatRequest{Stopped: true, Software: "suzume-node/0.2.0", Platform: "windows/amd64", Features: json.RawMessage(`{"std.input.overlay":true}`), Limits: json.RawMessage(`{"content_max_bytes":1024}`)})
	if e != nil {
		t.Fatalf("Heartbeat: %v", e)
	}
	if !hb.Stopped || !hb.ManifestRequired || hb.SecurityReload || hb.ProtocolReload || hb.E2EERecheck {
		t.Errorf("first heartbeat = %+v", hb)
	}
	if hb.Settings.HeartbeatSec != 15 || hb.Settings.PollWaitSec != 30 || hb.Settings.OfflineStopSec != 45 {
		t.Errorf("settings = %+v", hb.Settings)
	}
	if hb.ServerTime == "" {
		t.Errorf("server_time missing")
	}
	n, _ := env.st.NodeGet(ctx, nodeID)
	if n.ConnectionState != "online" || n.LastHeartbeatAt != env.clock.Now().Unix() || !strings.Contains(n.FeaturesJSON, "std.input.overlay") {
		t.Errorf("node after heartbeat = %+v", n)
	}

	// Serve a modified, signed bundle (disabled[] + protocol 0.2.0) over loopback.
	baseFiles, err := snp.EmbeddedFiles()
	if err != nil {
		t.Fatal(err)
	}
	makeBundle := func(mutateProtocol func(map[string]any)) (protocolBytes, sigBytes []byte, sha string) {
		files := map[string][]byte{}
		for k, v := range baseFiles.Files {
			files[k] = append([]byte(nil), v...)
		}
		var doc map[string]any
		if err := json.Unmarshal(files["protocol.json"], &doc); err != nil {
			t.Fatal(err)
		}
		mutateProtocol(doc)
		pb, _ := json.Marshal(doc)
		return pb, ed25519.Sign(priv, pb), "sha256:" + hex.EncodeToString(func() []byte { s := sha256.Sum256(pb); return s[:] }())
	}
	var curProto, curSig []byte
	var curSHA string
	mux := http.NewServeMux()
	mux.HandleFunc("/protocol.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(curProto) })
	mux.HandleFunc("/protocol.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(curSig) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ref := snp.SignedBundle{URL: srv.URL + "/protocol.json", SigURL: srv.URL + "/protocol.json.sig", KeyID: testPin.KeyID}
	svc2, err := NewService(Options{
		Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: env.keys,
		PinnedKeys: append(snp.EmbeddedPinnedKeys(), testPin), SignedBundleRef: &ref,
	})
	if err != nil {
		t.Fatalf("NewService with ref: %v", err)
	}
	env.svc = svc2
	// Initial: no disabled entries.
	if got := svc2.Disabled(); len(got) != 0 {
		t.Fatalf("initial disabled = %v", got)
	}

	// Reload with a bundle disabling std.fs.* -> security_reload.
	curProto, curSig, curSHA = makeBundle(func(doc map[string]any) {
		doc["disabled"] = []any{map[string]any{"kind": "operation", "target": "std.fs.*", "reason": "test"}}
	})
	ref.SHA256 = curSHA
	svc2.mu.Lock()
	svc2.ref = ref
	svc2.mu.Unlock()
	if err := svc2.ReloadSecurity(ctx); err != nil {
		t.Fatalf("ReloadSecurity: %v", err)
	}
	if got := svc2.Disabled(); len(got) != 1 || got[0] != "std.fs.*" {
		t.Errorf("disabled after reload = %v", got)
	}
	if !svc2.OperationDisabled("std.fs.read") || svc2.OperationDisabled("std.shell.exec") {
		t.Errorf("OperationDisabled after reload wrong")
	}
	ks, _ := env.st.SNPKillSwitchList(ctx)
	if len(ks) != 1 || ks[0] != "std.fs.*" {
		t.Errorf("snp_kill_switch = %v, want [std.fs.*]", ks)
	}
	hits, e := svc2.Heartbeat(ctx, nodeID, HeartbeatRequest{})
	if e != nil || !hits.SecurityReload || hits.ProtocolReload {
		t.Errorf("heartbeat after security reload = %+v %v", hits, e)
	}
	hits2, _ := svc2.Heartbeat(ctx, nodeID, HeartbeatRequest{})
	if hits2.SecurityReload || hits2.ProtocolReload {
		t.Errorf("security_reload must be one-shot: %+v", hits2)
	}

	// Reload that fails verification: sticky kill switch, error returned.
	curSig = append([]byte(nil), curSig...)
	curSig[0] ^= 0x01
	if err := svc2.ReloadSecurity(ctx); err == nil {
		t.Errorf("ReloadSecurity with a bad signature succeeded")
	}
	if got := svc2.Disabled(); len(got) != 1 || got[0] != "std.fs.*" {
		t.Errorf("sticky disabled lost after failed reload: %v", got)
	}
	if ks, _ := env.st.SNPKillSwitchList(ctx); len(ks) != 1 {
		t.Errorf("snp_kill_switch cleared by failed reload: %v", ks)
	}
	hits3, _ := svc2.Heartbeat(ctx, nodeID, HeartbeatRequest{})
	if hits3.SecurityReload {
		t.Errorf("failed reload must not notify security_reload")
	}

	// Protocol version change 0.2 -> 0.3: protocol_reload (not security).
	curProto, curSig, curSHA = makeBundle(func(doc map[string]any) {
		doc["protocol_minor"] = 3
		doc["disabled"] = []any{map[string]any{"kind": "operation", "target": "std.fs.*", "reason": "test"}}
	})
	ref.SHA256 = curSHA
	svc2.mu.Lock()
	svc2.ref = ref
	svc2.mu.Unlock()
	if err := svc2.ReloadSecurity(ctx); err != nil {
		t.Fatalf("ReloadSecurity 0.3: %v", err)
	}
	hits4, _ := svc2.Heartbeat(ctx, nodeID, HeartbeatRequest{})
	if !hits4.ProtocolReload || hits4.SecurityReload {
		t.Errorf("heartbeat after 0.3 reload = %+v", hits4)
	}
	// Downgrade back to 0.2 is refused and leaves 0.3 in force.
	curProto, curSig, curSHA = makeBundle(func(doc map[string]any) {
		doc["disabled"] = []any{map[string]any{"kind": "operation", "target": "std.fs.*", "reason": "test"}}
	})
	ref.SHA256 = curSHA
	svc2.mu.Lock()
	svc2.ref = ref
	svc2.mu.Unlock()
	if err := svc2.ReloadSecurity(ctx); err == nil {
		t.Errorf("downgrade reload succeeded")
	}
	if b := svc2.Bundle(); b.Protocol.ProtocolMinor != 3 {
		t.Errorf("bundle after refused downgrade = %s", b.ProtocolVersionString())
	}
	// A failed reload when no bundle was ever verified is fail-closed: the
	// ColdStart guard refuses pairing when bundleSnapshot is nil.
	svc2.mu.Lock()
	saved := svc2.bundle
	svc2.bundle = nil
	svc2.mu.Unlock()
	if _, pe := svc2.Pair(ctx, PairRequest{Name: "x", ProtocolVersions: []string{"0.2"}, NodeCommit: strings.Repeat("A", 43)}); pe == nil || pe.Code != "NP_SYS804" {
		t.Errorf("pair without verified bundle = %v, want NP_SYS804", pe)
	}
	if !svc2.OperationDisabled("std.node.ping") {
		t.Errorf("OperationDisabled without bundle must fail closed")
	}
	if err := svc2.ReloadSecurity(ctx); err == nil {
		t.Errorf("ReloadSecurity should fail on the downgrade bundle")
	}
	svc2.mu.Lock()
	svc2.bundle = saved
	svc2.mu.Unlock()
}

func TestSignedBundleHookShape(t *testing.T) {
	env := newTestEnv(t, nil)
	sb, ok := env.svc.SignedBundle().(snp.SignedBundle)
	if !ok {
		t.Fatalf("SignedBundle hook type = %T", env.svc.SignedBundle())
	}
	if sb.KeyID != snp.EmbeddedReleaseKeyID || sb.SHA256 != snp.ReleaseProtocolSHA256 {
		t.Errorf("signed bundle ref = %+v", sb)
	}
	raw, err := json.Marshal(sb)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"url", "sha256", "sig_url", "key_id", "public_key_url"} {
		if v, ok := m[k].(string); !ok || v == "" {
			t.Errorf("signed_bundle.%s missing", k)
		}
	}
	if got := env.svc.Disabled(); got == nil || len(got) != 0 {
		t.Errorf("Disabled() = %#v, want []", got)
	}
	_ = fmt.Sprintf
	_ = bytes.MinRead
}

// TestSNPSigningKeyMissingOrUndecryptableRefusesStartup covers H-01
// acceptance 3 and 4 at the domain boundary: NewService never generates the
// snp_server_p256 signing key. A missing key, a missing verified ActiveKey or
// a row that cannot be decrypted with the configured KEK all fail closed, and
// nothing is created, repaired or rotated.
func TestSNPSigningKeyMissingOrUndecryptableRefusesStartup(t *testing.T) {
	ctx := context.Background()

	t.Run("no snp_server_p256 in the verified active keys", func(t *testing.T) {
		env := newTestEnv(t, nil)
		before, err := env.st.ListServerKeys(ctx)
		if err != nil || len(before) != 3 {
			t.Fatalf("initial server_keys = %d, %v", len(before), err)
		}
		broken := *env.keys
		broken.SNPServerP256 = store.ActiveKey{}
		_, err = NewService(Options{Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: &broken})
		if err == nil || !strings.Contains(err.Error(), "snp_server_p256") {
			t.Fatalf("NewService without snp_server_p256 = %v, want an error naming snp_server_p256", err)
		}
		after, lerr := env.st.ListServerKeys(ctx)
		if lerr != nil || len(after) != len(before) {
			t.Fatalf("server_keys after refused startup = %d, %v (want %d, nothing generated)", len(after), lerr, len(before))
		}
	})

	t.Run("uninitialized store has no active key to load", func(t *testing.T) {
		env := newTestEnv(t, nil)
		dir := t.TempDir()
		clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
		st, err := store.Open(dir, store.Options{Clock: clock})
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if _, err := st.Migrate(ctx); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		// The E2EE key comes from another store's verified set so the signer
		// check is the one that must refuse.
		_, err = NewService(Options{Store: st, Clock: clock, KEK: env.kek, ServerKeys: env.keys})
		if err == nil || !strings.Contains(err.Error(), "no active server keys found") {
			t.Fatalf("NewService on an uninitialized store = %v, want KindNotInitialized-style error", err)
		}
		rows, lerr := st.ListServerKeys(ctx)
		if lerr != nil || len(rows) != 0 {
			t.Fatalf("NewService generated server_keys on an uninitialized store: %d, %v", len(rows), lerr)
		}
	})

	t.Run("row exists but cannot be decrypted with the configured KEK", func(t *testing.T) {
		env := newTestEnv(t, nil)
		before, err := env.st.ListServerKeys(ctx)
		if err != nil || len(before) != 3 {
			t.Fatalf("initial server_keys = %d, %v", len(before), err)
		}
		otherKEK, _, err := svcrypto.LoadOrCreateKEK(svcrypto.KEKOptions{Path: t.TempDir() + "/other.key", LookupEnv: func(string) (string, bool) { return "", false }})
		if err != nil {
			t.Fatalf("LoadOrCreateKEK(other): %v", err)
		}
		defer otherKEK.Zero()
		_, err = NewService(Options{Store: env.st, Clock: env.clock, KEK: otherKEK, ServerKeys: env.keys})
		if err == nil || !strings.Contains(err.Error(), "key_integrity") || !strings.Contains(err.Error(), "snp_server_p256") {
			t.Fatalf("NewService with a wrong KEK = %v, want a key_integrity error naming snp_server_p256", err)
		}
		after, lerr := env.st.ListServerKeys(ctx)
		if lerr != nil || len(after) != len(before) {
			t.Fatalf("server_keys after refused startup = %d, %v (want %d, nothing regenerated)", len(after), lerr, len(before))
		}
		for i := range before {
			if before[i].KeyID != after[i].KeyID || string(before[i].PrivateKeyEnc) != string(after[i].PrivateKeyEnc) {
				t.Errorf("server_keys row %d changed after refused startup", i)
			}
		}
	})
}
