package nodev0

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

type testEnv struct {
	t     *testing.T
	st    *store.Store
	clock *platform.FakeClock
	svc   *nodes.Service
	jobs  *jobs.Service
	srv   *httptest.Server
	host  string
}

func newTestEnv(t *testing.T, mutate func(*nodes.Options)) *testEnv {
	t.Helper()
	return newTestEnvOpts(t, mutate, 0)
}

// newTestEnvOpts is newTestEnv with an injectable streaming ReceiveTimeout
// (0 keeps the default 60s).
func newTestEnvOpts(t *testing.T, mutate func(*nodes.Options), receiveTimeout time.Duration) *testEnv {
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
	kek, _, err := svcrypto.LoadOrCreateKEK(svcrypto.KEKOptions{Path: dir + "/master.key", LookupEnv: func(string) (string, bool) { return "", false }})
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
	opts := nodes.Options{Store: st, Clock: clock, KEK: kek, ServerKeys: keys}
	if mutate != nil {
		mutate(&opts)
	}
	svc, err := nodes.NewService(opts)
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	evSvc, eerr := events.New(events.Options{Store: st, Clock: clock})
	if eerr != nil {
		t.Fatalf("events.New: %v", eerr)
	}
	jobSvc, jerr := jobs.New(jobs.Options{Store: st, Clock: clock, Events: evSvc})
	if jerr != nil {
		t.Fatalf("jobs.New: %v", jerr)
	}
	rt := httpapi.NewRouter(httpapi.Options{Clock: clock})
	if err := Register(rt, Options{Nodes: svc, Jobs: jobSvc, Clock: clock, ReceiveTimeout: receiveTimeout}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	srv := httptest.NewServer(rt)
	t.Cleanup(srv.Close)
	return &testEnv{t: t, st: st, clock: clock, svc: svc, jobs: jobSvc, srv: srv, host: strings.TrimPrefix(srv.URL, "http://")}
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

// nodeWireKeyID is the SNP v0.2.0 HTTP-signature wire keyid of jwk: its
// RFC 7638 JWK thumbprint (node_keys.jkt).
func nodeWireKeyID(t *testing.T, jwk svcrypto.JWK) string {
	t.Helper()
	thumb, err := jwk.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return thumb
}

type nodeIdent struct {
	nodeID string
	priv   *ecdsa.PrivateKey
	jwk    svcrypto.JWK
	keyID  string
}

func (e *testEnv) approvedNode(name string) nodeIdent {
	e.t.Helper()
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	jwk, err := svcrypto.JWKFromP256(&priv.PublicKey)
	if err != nil {
		e.t.Fatal(err)
	}
	nonce, _ := platform.NewNonce(32)
	commit, err := nodes.NodeCommit(jwk, nonce)
	if err != nil {
		e.t.Fatal(err)
	}
	resp, pe := e.svc.Pair(ctx, nodes.PairRequest{Name: name, Platform: "windows/amd64", ProtocolVersions: []string{"0.2"}, NodeCommit: commit})
	if pe != nil {
		e.t.Fatalf("Pair: %v", pe)
	}
	if re := e.svc.Reveal(ctx, resp.PairingID, jwk, nonce); re != nil {
		e.t.Fatalf("Reveal: %v", re)
	}
	code, err := nodes.ConfirmationCode(resp.PairingID, jwk, nonce, e.svc.ServerKeyJWK(), resp.ServerNonce)
	if err != nil {
		e.t.Fatal(err)
	}
	res, ae := e.svc.Approve(ctx, resp.PairingID, code, "owner_test")
	if ae != nil {
		e.t.Fatalf("Approve: %v", ae)
	}
	keyID := nodeWireKeyID(e.t, jwk)
	return nodeIdent{nodeID: res.NodeID, priv: priv, jwk: jwk, keyID: keyID}
}

func nonce(t *testing.T) string {
	t.Helper()
	n, err := platform.NewNonce(32)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *testEnv) newReq(method, path string, body []byte) *http.Request {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	return req
}

// sign signs req with snp.SignRequest at the fake clock time.
func (e *testEnv) sign(req *http.Request, body []byte, label, keyID string, priv *ecdsa.PrivateKey, non string) {
	e.t.Helper()
	if err := snp.SignRequest(req, body, label, keyID, priv, e.clock.Now(), non); err != nil {
		e.t.Fatalf("SignRequest: %v", err)
	}
}

func (e *testEnv) do(req *http.Request) (*http.Response, []byte) {
	e.t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("Do %s %s: %v", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read response: %v", err)
	}
	return resp, body
}

func testRequestBinding(req *http.Request) *snp.ResponseBinding {
	sigs, e := snp.ParseSignatureHeader(req.Header.Get(snp.HeaderSignature))
	if e != nil {
		return nil
	}
	if raw, ok := sigs["sig1"]; ok {
		return &snp.ResponseBinding{Label: "sig1", Signature: raw}
	}
	return nil
}

// verifyResp verifies the response signature (and Content-Digest) against the
// server_key and the request's sig1 binding.
func (e *testEnv) verifyResp(resp *http.Response, body []byte, req *http.Request, bindingOverride *snp.ResponseBinding) *snp.ParsedSignature {
	e.t.Helper()
	var binding *snp.ResponseBinding
	if bindingOverride != nil {
		binding = bindingOverride
	} else if req != nil {
		binding = testRequestBinding(req)
	}
	_, priv := e.svc.ServerKey()
	sig, verr := snp.VerifyResponse(snp.ResponseVerifyInput{
		Status: resp.StatusCode, Header: resp.Header, Body: body, Now: e.clock.Now(),
		ExpectedKeyID: e.svc.ServerKeyID(), PublicKey: &priv.PublicKey, Request: binding,
	})
	if verr != nil {
		e.t.Fatalf("response signature invalid (%s %s, status %d): %v body=%s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, verr, string(body))
	}
	return sig
}

// errCode returns the SNP error code of a /node/v0 error response. The body
// MUST be the SNP v0.2.0 §11 envelope {"error":{"code":...}} and the code MUST
// be the bare SNP code without the internal NP_ namespace prefix.
func errCode(t *testing.T, resp *http.Response, body []byte) string {
	t.Helper()
	var env struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("error body is not JSON: %s", string(body))
	}
	if env.Code != "" {
		t.Fatalf("error body is flat JSON, want the SNP §11 envelope: %s", string(body))
	}
	if env.Error == nil || env.Error.Code == "" {
		t.Fatalf("error body has no error.code: %s", string(body))
	}
	if strings.HasPrefix(env.Error.Code, "NP_") {
		t.Fatalf("SNP wire error code carries the internal NP_ prefix: %s", string(body))
	}
	return env.Error.Code
}

func TestPairFlowOverHTTP(t *testing.T) {
	env := newTestEnv(t, nil)
	// Unsigned POST /pair.
	nodePriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeJWK, _ := svcrypto.JWKFromP256(&nodePriv.PublicKey)
	nodeNonce := nonce(t)
	commit, _ := nodes.NodeCommit(nodeJWK, nodeNonce)
	pairBody, _ := json.Marshal(map[string]any{
		"name": "desk-pc", "platform": "windows/amd64", "software": "suzume-node/0.2.0",
		"protocol_versions": []string{"0.2"}, "node_commit": commit,
	})
	req := env.newReq(http.MethodPost, "/node/v0/pair", pairBody)
	req.Header.Set("Content-Type", "application/json")
	resp, body := env.do(req)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /pair = %d %s", resp.StatusCode, body)
	}
	// The 201 is self-signed with the server_key in its own body; no binding.
	var pairResp struct {
		PairingID   string       `json:"pairing_id"`
		ServerKey   svcrypto.JWK `json:"server_key"`
		ServerNonce string       `json:"server_nonce"`
		ExpiresIn   int          `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &pairResp); err != nil {
		t.Fatal(err)
	}
	if pairResp.PairingID == "" || !strings.HasPrefix(pairResp.PairingID, "pair_") || pairResp.ExpiresIn != 600 || pairResp.ServerNonce == "" {
		t.Fatalf("pair response = %+v", pairResp)
	}
	selfKey, kerr := pairResp.ServerKey.PublicKey()
	if kerr != nil {
		t.Fatalf("server_key JWK invalid: %v", kerr)
	}
	selfThumb, _ := pairResp.ServerKey.Thumbprint()
	if selfThumb != env.svc.ServerKeyID() {
		t.Errorf("201 server_key thumbprint = %s, want %s", selfThumb, env.svc.ServerKeyID())
	}
	if _, verr := snp.VerifyResponse(snp.ResponseVerifyInput{Status: 201, Header: resp.Header, Body: body, Now: env.clock.Now(), ExpectedKeyID: selfThumb, PublicKey: selfKey}); verr != nil {
		t.Fatalf("self-signed 201 does not verify: %v", verr)
	}
	if strings.Contains(resp.Header.Get(snp.HeaderSignatureInput), `"signature";req`) {
		t.Errorf("201 to unsigned request must omit the request binding")
	}
	if resp.Header.Get(snp.HeaderContentDigest) != snp.ContentDigestSHA256(body) {
		t.Errorf("201 Content-Digest missing or wrong")
	}

	// The wire keyid is the RFC 7638 thumbprint; the sha256:hex(SPKI) key id
	// is rejected as an unknown keyid on reveal and on signed requests.
	nodeIDKeyID := nodeWireKeyID(t, nodeJWK)
	spkiKeyID := nodeKeyID(t, nodeJWK)
	if nodeIDKeyID == spkiKeyID || strings.HasPrefix(nodeIDKeyID, "sha256:") {
		t.Fatalf("wire keyid %q is not an RFC 7638 thumbprint distinct from the SPKI key id", nodeIDKeyID)
	}
	revealBody, _ := json.Marshal(map[string]any{"node_key": nodeJWK, "node_nonce": nodeNonce})
	req = env.newReq(http.MethodPost, "/node/v0/pair/"+pairResp.PairingID+"/reveal", revealBody)
	req.Header.Set("Content-Type", "application/json")
	env.sign(req, revealBody, "sig1", spkiKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Fatalf("reveal signed with sha256 SPKI keyid = %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// GET /pair/{id} before reveal (signed with the new node_key) -> 401 AUT201.
	req = env.newReq(http.MethodGet, "/node/v0/pair/"+pairResp.PairingID, nil)
	env.sign(req, nil, "sig1", nodeIDKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Fatalf("pre-reveal GET = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// POST /pair/{id}/reveal signed with the RFC 7638 thumbprint -> 204.
	req = env.newReq(http.MethodPost, "/node/v0/pair/"+pairResp.PairingID+"/reveal", revealBody)
	req.Header.Set("Content-Type", "application/json")
	env.sign(req, revealBody, "sig1", nodeIDKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("reveal = %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get(snp.HeaderContentDigest) != "" {
		t.Errorf("204 must omit Content-Digest")
	}
	env.verifyResp(resp, body, req, nil)

	// After reveal, GET /pair/{id} with the sha256 SPKI key id -> 401 AUT201,
	// and with the RFC 7638 thumbprint -> 200 pending.
	req = env.newReq(http.MethodGet, "/node/v0/pair/"+pairResp.PairingID, nil)
	env.sign(req, nil, "sig1", spkiKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Fatalf("GET pair with sha256 SPKI keyid = %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	req = env.newReq(http.MethodGet, "/node/v0/pair/"+pairResp.PairingID, nil)
	env.sign(req, nil, "sig1", nodeIDKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET pair = %d %s", resp.StatusCode, body)
	}
	var st struct {
		Status string `json:"status"`
		NodeID string `json:"node_id"`
	}
	_ = json.Unmarshal(body, &st)
	if st.Status != "pending" || st.NodeID != "" {
		t.Fatalf("poll = %+v", st)
	}
	env.verifyResp(resp, body, req, nil)

	// Human approves with the confirmation code.
	code, _ := nodes.ConfirmationCode(pairResp.PairingID, nodeJWK, nodeNonce, pairResp.ServerKey, pairResp.ServerNonce)
	if _, ae := env.svc.Approve(context.Background(), pairResp.PairingID, code, "owner_test"); ae != nil {
		t.Fatalf("Approve: %v", ae)
	}
	req = env.newReq(http.MethodGet, "/node/v0/pair/"+pairResp.PairingID, nil)
	env.sign(req, nil, "sig1", nodeIDKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET approved pair = %d %s", resp.StatusCode, body)
	}
	_ = json.Unmarshal(body, &st)
	if st.Status != "approved" || !strings.HasPrefix(st.NodeID, "node_") {
		t.Fatalf("approved poll = %+v", st)
	}
	env.verifyResp(resp, body, req, nil)

	// Invalid wait parameter -> 400 NP_TRN101 (signed).
	req = env.newReq(http.MethodGet, "/node/v0/pair/"+pairResp.PairingID+"?wait=-1", nil)
	env.sign(req, nil, "sig1", nodeIDKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, body) != "TRN101" {
		t.Fatalf("wait=-1 -> %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Unknown pairing -> 410 NP_AUT206.
	req = env.newReq(http.MethodGet, "/node/v0/pair/pair_01ARZ3NDEKTSV4RRFFQ69G5FAV", nil)
	env.sign(req, nil, "sig1", nodeIDKeyID, nodePriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusGone || errCode(t, resp, body) != "AUT206" {
		t.Fatalf("unknown pairing -> %d %s", resp.StatusCode, body)
	}
}

func TestUnsignedAndOversizedPairBody(t *testing.T) {
	env := newTestEnv(t, nil)
	// Raw huge Content-Length on unsigned POST /pair: rejected with 413
	// NP_TRN103 before any body allocation or signature work.
	conn, err := net.Dial("tcp", env.host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "POST /node/v0/pair HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 999999999999\r\n\r\n", env.host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("huge Content-Length POST /pair -> %d %s, want 413", resp.StatusCode, body)
	}
	if errCode(t, resp, body) != "TRN103" {
		t.Errorf("huge Content-Length code = %s, want NP_TRN103", errCode(t, resp, body))
	}
	// The error response is itself signed (no request binding: unsigned request).
	_, priv := env.svc.ServerKey()
	if _, verr := snp.VerifyResponse(snp.ResponseVerifyInput{
		Status: 413, Header: resp.Header, Body: body, Now: env.clock.Now(),
		ExpectedKeyID: env.svc.ServerKeyID(), PublicKey: &priv.PublicKey,
	}); verr != nil {
		t.Errorf("413 error response is not verifiably signed: %v", verr)
	}
	// Chunked/streamed body that exceeds 4 KiB without Content-Length -> 413.
	big := bytes.Repeat([]byte("a"), 5000)
	req := env.newReq(http.MethodPost, "/node/v0/pair", big)
	req.ContentLength = -1 // chunked
	resp2, body2 := env.do(req)
	if resp2.StatusCode != http.StatusRequestEntityTooLarge || errCode(t, resp2, body2) != "TRN103" {
		t.Errorf("oversized chunked /pair -> %d %s, want 413 NP_TRN103", resp2.StatusCode, body2)
	}
	// Unsigned small invalid POST /pair -> 400 NP_TRN101 (signed).
	req = env.newReq(http.MethodPost, "/node/v0/pair", []byte("{not json"))
	resp3, body3 := env.do(req)
	if resp3.StatusCode != http.StatusBadRequest || errCode(t, resp3, body3) != "TRN101" {
		t.Errorf("bad JSON /pair -> %d %s", resp3.StatusCode, body3)
	}
	// Unsigned signed-route request -> 401 NP_AUT201.
	req = env.newReq(http.MethodPost, "/node/v0/ping", []byte(`{"nonce":"abc"}`))
	resp4, body4 := env.do(req)
	if resp4.StatusCode != http.StatusUnauthorized || errCode(t, resp4, body4) != "AUT201" {
		t.Errorf("unsigned ping -> %d %s", resp4.StatusCode, body4)
	}
	env.verifyResp(resp4, body4, req, nil)
}

func TestSignedEndpointAuthErrorsAndPing(t *testing.T) {
	env := newTestEnv(t, nil)
	n := env.approvedNode("desk")
	pingBody := []byte(`{"nonce":"abc-123"}`)

	// Valid ping with the approved node key.
	req := env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Node-Protocol", "0.2")
	env.sign(req, pingBody, "sig1", n.keyID, n.priv, nonce(t))
	resp, body := env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ping = %d %s", resp.StatusCode, body)
	}
	var pr struct {
		Nonce      string `json:"nonce"`
		ServerTime string `json:"server_time"`
	}
	_ = json.Unmarshal(body, &pr)
	if pr.Nonce != "abc-123" || pr.ServerTime == "" {
		t.Errorf("ping response = %+v", pr)
	}
	env.verifyResp(resp, body, req, nil)
	// The verified Node-Protocol header was persisted on the node.
	node, _ := env.st.NodeGet(context.Background(), n.nodeID)
	if node.VerifiedMajor != 0 || node.VerifiedMinor != 2 {
		t.Errorf("verified protocol = %d.%d.%d", node.VerifiedMajor, node.VerifiedMinor, node.VerifiedPatch)
	}

	// Nonce replay: send the exact same request again -> 401 NP_AUT203.
	resp, body = env.do(req.Clone(context.Background()))
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT203" {
		t.Errorf("replayed nonce -> %d %s, want 401 NP_AUT203", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Clock skew: created +120 s ahead -> 401 NP_AUT204 with server_time.
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	if err := snp.SignRequest(req, pingBody, "sig1", n.keyID, n.priv, env.clock.Now().Add(120*time.Second), nonce(t)); err != nil {
		t.Fatal(err)
	}
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT204" {
		t.Fatalf("clock skew -> %d %s, want 401 NP_AUT204", resp.StatusCode, body)
	}
	var errObj struct {
		Error struct {
			Code       string `json:"code"`
			ServerTime string `json:"server_time"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &errObj)
	if errObj.Error.ServerTime != env.clock.Now().Format(time.RFC3339) {
		t.Errorf("AUT204 server_time = %q, want %q", errObj.Error.ServerTime, env.clock.Now().Format(time.RFC3339))
	}
	env.verifyResp(resp, body, req, nil)

	// Content-Digest tampered after signing -> 401 NP_AUT202.
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	env.sign(req, pingBody, "sig1", n.keyID, n.priv, nonce(t))
	req.Header.Set(snp.HeaderContentDigest, snp.ContentDigestSHA256([]byte("other")))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT202" {
		t.Errorf("tampered digest -> %d %s, want 401 NP_AUT202", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Unknown keyid -> 401 NP_AUT201.
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherJWK, _ := svcrypto.JWKFromP256(&otherPriv.PublicKey)
	otherID := nodeWireKeyID(t, otherJWK)
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	env.sign(req, pingBody, "sig1", otherID, otherPriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Errorf("unknown key -> %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}

	// The node's own sha256:hex(SPKI) key id is not a valid wire keyid -> 401 NP_AUT201.
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	env.sign(req, pingBody, "sig1", nodeKeyID(t, n.jwk), n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Errorf("ping with sha256 SPKI keyid -> %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Unsupported Node-Protocol -> 426 NP_TRN105.
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	req.Header.Set("Node-Protocol", "1.0")
	env.sign(req, pingBody, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUpgradeRequired || errCode(t, resp, body) != "TRN105" {
		t.Errorf("Node-Protocol 1.0 -> %d %s, want 426 NP_TRN105", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Invalid ping nonce (reflection guard) -> 400 NP_TRN101.
	badPing := []byte(`{"nonce":"<script>alert(1)</script>"}`)
	req = env.newReq(http.MethodPost, "/node/v0/ping", badPing)
	env.sign(req, badPing, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, body) != "TRN101" {
		t.Errorf("bad ping nonce -> %d %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "<script>") {
		t.Errorf("error response reflected the caller string")
	}
}

func TestKeysEndpointsAndDualSignature(t *testing.T) {
	env := newTestEnv(t, nil)
	n := env.approvedNode("desk")
	ctx := context.Background()

	// GET /keys signed.
	req := env.newReq(http.MethodGet, "/node/v0/keys", nil)
	env.sign(req, nil, "sig1", n.keyID, n.priv, nonce(t))
	resp, body := env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /keys = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), `"next_server_key":null`) {
		t.Errorf("GET /keys body = %s", body)
	}
	var keysBody struct {
		ServerKey svcrypto.JWK `json:"server_key"`
	}
	_ = json.Unmarshal(body, &keysBody)
	if thumb, _ := keysBody.ServerKey.Thumbprint(); thumb != env.svc.ServerKeyID() {
		t.Errorf("server_key mismatch")
	}
	env.verifyResp(resp, body, req, nil)

	// GET /keys with the sha256:hex(SPKI) key id fails -> 401 NP_AUT201.
	req = env.newReq(http.MethodGet, "/node/v0/keys", nil)
	env.sign(req, nil, "sig1", nodeKeyID(t, n.jwk), n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Errorf("GET /keys with sha256 SPKI keyid -> %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}

	// Build PUT /keys with dual signatures sig1 (old) and sig2 (new); the wire
	// keyid of each signature is the RFC 7638 thumbprint of that node_key.
	newPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	newJWK, _ := svcrypto.JWKFromP256(&newPriv.PublicKey)
	newID := nodeWireKeyID(t, newJWK)
	putBody, _ := json.Marshal(map[string]any{"node_key": newJWK})
	makeDual := func(sig1KeyID string, sig1Priv *ecdsa.PrivateKey, sig2KeyID string, sig2Priv *ecdsa.PrivateKey) (*http.Request, *snp.ResponseBinding) {
		r := env.newReq(http.MethodPut, "/node/v0/keys", putBody)
		r.Header.Set("Content-Type", "application/json")
		env.sign(r, putBody, "sig1", sig1KeyID, sig1Priv, nonce(t))
		env.sign(r, putBody, "sig2", sig2KeyID, sig2Priv, nonce(t))
		return r, testRequestBinding(r)
	}

	// Single signature (no sig2) -> 401 NP_AUT202.
	single := env.newReq(http.MethodPut, "/node/v0/keys", putBody)
	env.sign(single, putBody, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(single)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT202" {
		t.Errorf("single-signed PUT /keys -> %d %s, want 401 NP_AUT202", resp.StatusCode, body)
	}
	// sig2 signed by the wrong key -> 401 NP_AUT202.
	req, _ = makeDual(n.keyID, n.priv, newID, n.priv)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT202" {
		t.Errorf("sig2 wrong key -> %d %s, want 401 NP_AUT202", resp.StatusCode, body)
	}
	// sig1 using the sha256:hex(SPKI) key id of the old key -> 401 NP_AUT201.
	req, _ = makeDual(nodeKeyID(t, n.jwk), n.priv, newID, newPriv)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Errorf("PUT /keys sig1 with sha256 SPKI keyid -> %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}
	// sig2 keyid must be the RFC 7638 thumbprint of the new node_key; the
	// sha256:hex(SPKI) key id of the new key -> 401 NP_AUT202.
	req, _ = makeDual(n.keyID, n.priv, nodeKeyID(t, newJWK), newPriv)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT202" {
		t.Errorf("PUT /keys sig2 with sha256 SPKI keyid -> %d %s, want 401 NP_AUT202", resp.StatusCode, body)
	}
	// Identical new key -> 409 NP_TRN107.
	sameJWK := n.jwk
	sameID := n.keyID
	sameBody, _ := json.Marshal(map[string]any{"node_key": sameJWK})
	req = env.newReq(http.MethodPut, "/node/v0/keys", sameBody)
	env.sign(req, sameBody, "sig1", n.keyID, n.priv, nonce(t))
	env.sign(req, sameBody, "sig2", sameID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusConflict || errCode(t, resp, body) != "TRN107" {
		t.Errorf("identical key rotation -> %d %s, want 409 NP_TRN107", resp.StatusCode, body)
	}

	// Valid rotation -> 204 signed by the active server_key, binding sig1.
	req, binding := makeDual(n.keyID, n.priv, newID, newPriv)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("PUT /keys = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, binding)

	// Old key no longer accepted, new key accepted.
	req = env.newReq(http.MethodGet, "/node/v0/keys", nil)
	env.sign(req, nil, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT201" {
		t.Errorf("old key after rotation -> %d %s, want 401 NP_AUT201", resp.StatusCode, body)
	}
	req = env.newReq(http.MethodGet, "/node/v0/keys", nil)
	env.sign(req, nil, "sig1", newID, newPriv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("new key after rotation -> %d %s", resp.StatusCode, body)
	}
	// Replayed signature nonce on PUT /keys: build a dual-signed request whose
	// new key is already bound (so the first call fails with 409 NP_TRN107
	// after its nonces are recorded); the identical second call replays sig1's
	// nonce and must answer 401 NP_AUT203.
	conflictJWK := n.jwk // retired original key, still bound to this node
	conflictBody, _ := json.Marshal(map[string]any{"node_key": conflictJWK})
	replay := env.newReq(http.MethodPut, "/node/v0/keys", conflictBody)
	replay.Header.Set("Content-Type", "application/json")
	env.sign(replay, conflictBody, "sig1", newID, newPriv, nonce(t))
	env.sign(replay, conflictBody, "sig2", n.keyID, n.priv, nonce(t))
	resp, body = env.do(replay)
	if resp.StatusCode != http.StatusConflict || errCode(t, resp, body) != "TRN107" {
		t.Fatalf("bound-key rotation = %d %s, want 409 NP_TRN107", resp.StatusCode, body)
	}
	resp, body = env.do(replay.Clone(context.Background()))
	if resp.StatusCode != http.StatusUnauthorized || errCode(t, resp, body) != "AUT203" {
		t.Errorf("replayed PUT /keys -> %d %s, want 401 NP_AUT203", resp.StatusCode, body)
	}
	_ = ctx
}

func TestE2EEEndpointsAndHeartbeatEncryption(t *testing.T) {
	// Server policy require: E2EE is mandatory once the Node declares support.
	env := newTestEnv(t, func(o *nodes.Options) { o.E2EEPolicy = snp.PolicyRequire })
	n := env.approvedNode("desk")
	ctx := context.Background()

	// GET /e2ee initial (Node unsupported) -> 200 mode blocked with error NP_CRP302.
	req := env.newReq(http.MethodGet, "/node/v0/e2ee", nil)
	env.sign(req, nil, "sig1", n.keyID, n.priv, nonce(t))
	resp, body := env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /e2ee = %d %s", resp.StatusCode, body)
	}
	var e2eeResp struct {
		Server struct {
			Supported bool          `json:"supported"`
			Policy    string        `json:"policy"`
			E2EEKey   *svcrypto.JWK `json:"e2ee_key"`
		} `json:"server"`
		Mode  string  `json:"mode"`
		Error *string `json:"error"`
	}
	_ = json.Unmarshal(body, &e2eeResp)
	if e2eeResp.Mode != "blocked" || e2eeResp.Error == nil || *e2eeResp.Error != "CRP302" || !e2eeResp.Server.Supported || e2eeResp.Server.E2EEKey == nil {
		t.Fatalf("initial e2ee = %+v (body %s)", e2eeResp, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Heartbeat in plaintext while blocked -> 501 NP_CRP302 (no plaintext accepted).
	hbBody := []byte(`{"stopped":false,"software":"suzume-node/0.2.0","platform":"windows/amd64"}`)
	req = env.newReq(http.MethodPost, "/node/v0/heartbeat", hbBody)
	req.Header.Set("Content-Type", "application/json")
	env.sign(req, hbBody, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusNotImplemented || errCode(t, resp, body) != "CRP302" {
		t.Errorf("plaintext heartbeat while blocked -> %d %s, want 501 NP_CRP302", resp.StatusCode, body)
	}

	// PUT /e2ee: Node declares supported + prefer + e2ee_key -> mode e2ee.
	nodeE2EEPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	nodeE2EEJWK, _ := svcrypto.JWKFromUncompressedP256(nodeE2EEPriv.PublicKey().Bytes())
	nodeE2EEKid, _ := nodeE2EEJWK.Thumbprint()
	putBody, _ := json.Marshal(map[string]any{"supported": true, "policy": "prefer", "e2ee_key": nodeE2EEJWK})
	req = env.newReq(http.MethodPut, "/node/v0/e2ee", putBody)
	env.sign(req, putBody, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /e2ee = %d %s", resp.StatusCode, body)
	}
	e2eeResp = struct {
		Server struct {
			Supported bool          `json:"supported"`
			Policy    string        `json:"policy"`
			E2EEKey   *svcrypto.JWK `json:"e2ee_key"`
		} `json:"server"`
		Mode  string  `json:"mode"`
		Error *string `json:"error"`
	}{}
	_ = json.Unmarshal(body, &e2eeResp)
	if e2eeResp.Mode != "e2ee" || e2eeResp.Error != nil {
		t.Fatalf("PUT /e2ee mode = %+v (body %s)", e2eeResp, body)
	}
	env.verifyResp(resp, body, req, nil)
	serverKid, _ := e2eeResp.Server.E2EEKey.Thumbprint()
	serverPub, _ := e2eeResp.Server.E2EEKey.ECDHPublicKey()

	// Heartbeat in plaintext while e2ee is negotiated -> 403 NP_CRP301.
	req = env.newReq(http.MethodPost, "/node/v0/heartbeat", hbBody)
	req.Header.Set("Content-Type", "application/json")
	env.sign(req, hbBody, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusForbidden || errCode(t, resp, body) != "CRP301" {
		t.Errorf("plaintext heartbeat under e2ee -> %d %s, want 403 NP_CRP301", resp.StatusCode, body)
	}

	// Encrypted heartbeat (encrypt-then-sign): Node -> Server uses the SERVER kid.
	non := nonce(t)
	hdrVal := snp.FormatNodeE2EEHeader(serverKid, "application/json")
	aad := snp.RequestAAD{
		Method: http.MethodPost, Authority: env.host, PathQuery: "/node/v0/heartbeat",
		SigKeyID: n.keyID, Nonce: non, NodeE2EE: hdrVal,
	}.Bytes()
	wire, err := svcrypto.SealP256HPKE(serverPub, aad, hbBody)
	if err != nil {
		t.Fatal(err)
	}
	req = env.newReq(http.MethodPost, "/node/v0/heartbeat", wire)
	req.Header.Set("Content-Type", snp.ContentTypeE2EE)
	req.Header.Set(snp.HeaderNodeE2EE, hdrVal)
	req.Header.Set(snp.HeaderContentDigest, snp.ContentDigestSHA256(wire))
	env.sign(req, wire, "sig1", n.keyID, n.priv, non)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("encrypted heartbeat = %d %s", resp.StatusCode, body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), snp.ContentTypeE2EE) {
		t.Errorf("heartbeat response Content-Type = %s, want %s", resp.Header.Get("Content-Type"), snp.ContentTypeE2EE)
	}
	respHdr := resp.Header.Get(snp.HeaderNodeE2EE)
	if !strings.Contains(respHdr, nodeE2EEKid) {
		t.Errorf("response Node-E2EE = %s, want node kid %s", respHdr, nodeE2EEKid)
	}
	// The response signature covers the encrypted wire bytes.
	env.verifyResp(resp, body, req, nil)
	// Decrypt with the Node's e2ee private key.
	respAAD := snp.ResponseAAD{
		Status: 200, Method: http.MethodPost, PathQuery: "/node/v0/heartbeat",
		ServerKeyID: env.svc.ServerKeyID(), RequestNonce: non, NodeE2EE: respHdr,
	}.Bytes()
	plain, oerr := svcrypto.OpenP256HPKE(nodeE2EEPriv, respAAD, body)
	if oerr != nil {
		t.Fatalf("heartbeat response decrypt failed: %v", oerr)
	}
	var hb struct {
		Stopped          bool   `json:"stopped"`
		ManifestRequired bool   `json:"manifest_required"`
		ServerTime       string `json:"server_time"`
		Settings         struct {
			HeartbeatSec int `json:"heartbeat_sec"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(plain, &hb); err != nil {
		t.Fatalf("heartbeat plaintext: %v (%s)", err, plain)
	}
	if hb.ManifestRequired != true || hb.ServerTime != env.clock.Now().Format(time.RFC3339) || hb.Settings.HeartbeatSec != 15 {
		t.Errorf("heartbeat response = %+v", hb)
	}

	// A corrupted encrypted body -> 400 NP_CRP303 (signed error).
	badWire := append([]byte(nil), wire...)
	badWire[len(badWire)-1] ^= 0xff
	non2 := nonce(t)
	req = env.newReq(http.MethodPost, "/node/v0/heartbeat", badWire)
	req.Header.Set("Content-Type", snp.ContentTypeE2EE)
	req.Header.Set(snp.HeaderNodeE2EE, hdrVal)
	req.Header.Set(snp.HeaderContentDigest, snp.ContentDigestSHA256(badWire))
	env.sign(req, badWire, "sig1", n.keyID, n.priv, non2)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, body) != "CRP303" {
		t.Errorf("corrupted encrypted heartbeat -> %d %s, want 400 NP_CRP303", resp.StatusCode, body)
	}
	// Stale kid -> 409 NP_CRP304.
	staleHdr := snp.FormatNodeE2EEHeader("unknown-kid", "application/json")
	req = env.newReq(http.MethodPost, "/node/v0/heartbeat", wire)
	req.Header.Set("Content-Type", snp.ContentTypeE2EE)
	req.Header.Set(snp.HeaderNodeE2EE, staleHdr)
	req.Header.Set(snp.HeaderContentDigest, snp.ContentDigestSHA256(wire))
	env.sign(req, wire, "sig1", n.keyID, n.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusConflict || errCode(t, resp, body) != "CRP304" {
		t.Errorf("stale kid heartbeat -> %d %s, want 409 NP_CRP304", resp.StatusCode, body)
	}

	// Server prefer: negotiated plaintext heartbeat succeeds as signed JSON.
	preferEnv := newTestEnv(t, nil)
	pn := preferEnv.approvedNode("desk2")
	req = preferEnv.newReq(http.MethodPost, "/node/v0/heartbeat", hbBody)
	req.Header.Set("Content-Type", "application/json")
	preferEnv.sign(req, hbBody, "sig1", pn.keyID, pn.priv, nonce(t))
	resp, body = preferEnv.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plaintext heartbeat (prefer) = %d %s", resp.StatusCode, body)
	}
	preferEnv.verifyResp(resp, body, req, nil)
	_ = ctx
	_ = errors.New
}
