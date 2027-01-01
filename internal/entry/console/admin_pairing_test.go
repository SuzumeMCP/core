package consoleentry

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// newPairing creates a pairing through the real nodes.Service commit-reveal
// flow (Pair, and Reveal unless reveal is false) and returns its pairing id
// and correct confirmation code. The Console decision tests drive the HTTP
// handler handlePairingDecision against this state.
func (e *adminEnv) newPairing(t *testing.T, name string, reveal bool) (pairingID, code string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwk, err := svcrypto.JWKFromP256(&priv.PublicKey)
	if err != nil {
		t.Fatalf("JWKFromP256: %v", err)
	}
	nonce, err := platform.NewNonce(32)
	if err != nil {
		t.Fatalf("NewNonce: %v", err)
	}
	commit, err := nodes.NodeCommit(jwk, nonce)
	if err != nil {
		t.Fatalf("NodeCommit: %v", err)
	}
	resp, pe := e.nodes.Pair(e.ctx, nodes.PairRequest{
		Name: name, Platform: "windows/amd64", Software: "suzume-node/0.2.0",
		ProtocolVersions: []string{"0.2"}, NodeCommit: commit,
	})
	if pe != nil {
		t.Fatalf("Pair: %v", pe)
	}
	if reveal {
		if re := e.nodes.Reveal(e.ctx, resp.PairingID, jwk, nonce); re != nil {
			t.Fatalf("Reveal: %v", re)
		}
	}
	code, err = nodes.ConfirmationCode(resp.PairingID, jwk, nonce, e.nodes.ServerKeyJWK(), resp.ServerNonce)
	if err != nil {
		t.Fatalf("ConfirmationCode: %v", err)
	}
	return resp.PairingID, code
}

// pairingDecisionPath is POST /console/v0/nodes/pairings/{id}/decision.
func pairingDecisionPath(id string) string {
	return PathNodePairings + "/" + id + "/decision"
}

// TestPairingDecisionApproveHTTP covers a normal approve through the Console
// HTTP endpoint: 200, the pairing becomes approved and the new Node exists.
func TestPairingDecisionApproveHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	pairingID, code := e.newPairing(t, "studio-pc", true)

	rec := e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":"approve","code":"`+code+`"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["status"] != "approved" || body["pairing_id"] != pairingID {
		t.Errorf("approve body = %v", body)
	}
	nodeID, _ := body["node_id"].(string)
	if !strings.HasPrefix(nodeID, "node_") {
		t.Errorf("approve node_id = %q, want node_ prefix", nodeID)
	}
	p, err := e.st.PairingGet(e.ctx, pairingID)
	if err != nil || p.Status != store.PairingApproved || p.NodeID != nodeID || p.DecidedBy != testAdminID {
		t.Errorf("stored pairing after approve = %+v (err=%v), want approved node_id=%s decided_by=%s", p, err, nodeID, testAdminID)
	}
	node, err := e.st.NodeGet(e.ctx, nodeID)
	if err != nil || node.Status != "active" || node.Name != "studio-pc" {
		t.Errorf("approved node = %+v (err=%v), want active studio-pc", node, err)
	}
}

// TestPairingDecisionDenyHTTP covers a normal deny through the Console HTTP
// endpoint: 200, the pairing becomes denied and no Node is created.
func TestPairingDecisionDenyHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	pairingID, _ := e.newPairing(t, "deny-pc", true)

	rec := e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":"deny"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["status"] != "denied" || body["pairing_id"] != pairingID {
		t.Errorf("deny body = %v", body)
	}
	if _, hasNode := body["node_id"]; hasNode {
		t.Errorf("deny body carries node_id = %v", body["node_id"])
	}
	p, err := e.st.PairingGet(e.ctx, pairingID)
	if err != nil || p.Status != store.PairingDenied || p.NodeID != "" {
		t.Errorf("stored pairing after deny = %+v (err=%v), want denied without node_id", p, err)
	}
	nodesList, e2 := e.nodes.ListNodes(e.ctx, "", true)
	if e2 != nil || len(nodesList) != 0 {
		t.Errorf("nodes after deny = %d (err=%v), want 0", len(nodesList), e2)
	}
}

// TestPairingDecisionAlreadyDecidedHTTP covers re-deciding a terminal pairing
// (after approve and after deny, with either decision): 409 CO_RES401.
func TestPairingDecisionAlreadyDecidedHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()

	// approve -> then approve again / deny: both 409 CO_RES401.
	approvedID, approvedCode := e.newPairing(t, "approved-pc", true)
	rec := e.do(http.MethodPost, pairingDecisionPath(approvedID),
		`{"decision":"approve","code":"`+approvedCode+`"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("first approve = %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"approve after approve", `{"decision":"approve","code":"` + approvedCode + `"}`},
		{"deny after approve", `{"decision":"deny"}`},
	} {
		rec := e.do(http.MethodPost, pairingDecisionPath(approvedID), tc.body, ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES401" {
			t.Errorf("%s = %d %s, want 409 CO_RES401", tc.name, rec.Code, rec.Body.String())
		}
	}

	// deny -> then deny again / approve with the right code: both 409 CO_RES401.
	deniedID, deniedCode := e.newPairing(t, "denied-pc", true)
	rec = e.do(http.MethodPost, pairingDecisionPath(deniedID),
		`{"decision":"deny"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("first deny = %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"deny after deny", `{"decision":"deny"}`},
		{"approve after deny", `{"decision":"approve","code":"` + deniedCode + `"}`},
	} {
		rec := e.do(http.MethodPost, pairingDecisionPath(deniedID), tc.body, ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES401" {
			t.Errorf("%s = %d %s, want 409 CO_RES401", tc.name, rec.Code, rec.Body.String())
		}
	}
	// The denied pairing stays denied and the approved one stays approved.
	if p, _ := e.st.PairingGet(e.ctx, deniedID); p.Status != store.PairingDenied || p.NodeID != "" {
		t.Errorf("denied pairing changed = %+v", p)
	}
	if p, _ := e.st.PairingGet(e.ctx, approvedID); p.Status != store.PairingApproved {
		t.Errorf("approved pairing changed = %+v", p)
	}
}

// TestPairingDecisionUnrevealedHTTP covers deciding a committed (not yet
// revealed) pairing: 409 CO_RES401, and the pairing stays committed.
func TestPairingDecisionUnrevealedHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	pairingID, code := e.newPairing(t, "unrevealed-pc", false)

	for _, tc := range []struct {
		name string
		body string
	}{
		{"approve unrevealed", `{"decision":"approve","code":"` + code + `"}`},
		{"deny unrevealed", `{"decision":"deny"}`},
	} {
		rec := e.do(http.MethodPost, pairingDecisionPath(pairingID), tc.body, ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES401" {
			t.Errorf("%s = %d %s, want 409 CO_RES401", tc.name, rec.Code, rec.Body.String())
		}
	}
	p, err := e.st.PairingGet(e.ctx, pairingID)
	if err != nil || p.Status != store.PairingCommitted || p.NodeID != "" {
		t.Errorf("unrevealed pairing after decision = %+v (err=%v), want still committed", p, err)
	}
}

// TestPairingDecisionExpiredHTTP covers deciding an expired pairing:
// 410 NP_AUT206 (PAIRING_EXPIRED), as the SNP pairing state machine defines.
func TestPairingDecisionExpiredHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()

	now := e.clock.Now().Unix()
	expiredID := "pair_01EXPIRED0000000000000000"
	if err := e.st.PairingCreate(e.ctx, store.Pairing{
		PairingID: expiredID, NodeCommit: strings.Repeat("A", 43), NodeKey: "a2V5",
		NodeNonce: "nn", ServerNonce: "sn", ServerKeyID: e.nodes.ServerKeyID(),
		Status: store.PairingRevealed, CreatedAt: now - 700, ExpiresAt: now - 1, Name: "stale-pc",
	}); err != nil {
		t.Fatalf("PairingCreate expired: %v", err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"approve expired", `{"decision":"approve","code":"0000-0000"}`},
		{"deny expired", `{"decision":"deny"}`},
	} {
		rec := e.do(http.MethodPost, pairingDecisionPath(expiredID), tc.body, ls.secureHeaders(), ls.cookie)
		if rec.Code != http.StatusGone || errorCode(t, rec) != "NP_AUT206" {
			t.Errorf("%s = %d %s, want 410 NP_AUT206", tc.name, rec.Code, rec.Body.String())
		}
	}
	p, err := e.st.PairingGet(e.ctx, expiredID)
	if err != nil || p.Status != store.PairingExpired {
		t.Errorf("expired pairing after decision = %+v (err=%v), want expired", p, err)
	}
}

// TestPairingDecisionCodeMismatchHTTP covers a wrong confirmation code:
// 403 NP_AUT205 for the first two attempts, then 410 NP_AUT206 on the third
// (the pairing is discarded), and the pairing stays discarded afterwards.
func TestPairingDecisionCodeMismatchHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	pairingID, code := e.newPairing(t, "mismatch-pc", true)

	for i := 1; i <= 3; i++ {
		rec := e.do(http.MethodPost, pairingDecisionPath(pairingID),
			`{"decision":"approve","code":"ZZZZ-ZZZZ"}`, ls.secureHeaders(), ls.cookie)
		wantStatus, wantCode := http.StatusForbidden, "NP_AUT205"
		if i == 3 {
			wantStatus, wantCode = http.StatusGone, "NP_AUT206"
		}
		if rec.Code != wantStatus || errorCode(t, rec) != wantCode {
			t.Errorf("mismatch %d = %d %s, want %d %s", i, rec.Code, rec.Body.String(), wantStatus, wantCode)
		}
		if i < 3 {
			if p, _ := e.st.PairingGet(e.ctx, pairingID); p.Status != store.PairingRevealed || p.Mismatches != i {
				t.Errorf("pairing after mismatch %d = %+v, want revealed mismatches=%d", i, p, i)
			}
		}
	}
	if p, _ := e.st.PairingGet(e.ctx, pairingID); p.Status != store.PairingDiscarded || p.Mismatches != 3 {
		t.Errorf("pairing after 3 mismatches = %+v, want discarded mismatches=3", p)
	}
	// The right code after the lockout is still refused as discarded.
	rec := e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":"approve","code":"`+code+`"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusGone || errorCode(t, rec) != "NP_AUT206" {
		t.Errorf("right code after discard = %d %s, want 410 NP_AUT206", rec.Code, rec.Body.String())
	}
	// Denying a discarded pairing is also 410 NP_AUT206.
	rec = e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":"deny"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusGone || errorCode(t, rec) != "NP_AUT206" {
		t.Errorf("deny discarded = %d %s, want 410 NP_AUT206", rec.Code, rec.Body.String())
	}
}

// TestPairingDecisionNotFoundAndValidationHTTP covers an unknown pairing id
// (404 CO_RES301) and the request validation branches of the handler.
func TestPairingDecisionNotFoundAndValidationHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()

	rec := e.do(http.MethodPost, pairingDecisionPath("pair_01DOESNOTEXIST000000000000"),
		`{"decision":"approve","code":"0000-0000"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Errorf("unknown pairing = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	pairingID, code := e.newPairing(t, "validation-pc", true)
	// missing body.
	rec = e.do(http.MethodPost, pairingDecisionPath(pairingID), "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ101" {
		t.Errorf("missing body = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	// decision must be approve or deny.
	rec = e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":"maybe"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Errorf("invalid decision = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	// malformed JSON body.
	rec = e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ101" {
		t.Errorf("malformed body = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	// The rejected requests did not consume the pairing.
	if p, _ := e.st.PairingGet(e.ctx, pairingID); p.Status != store.PairingRevealed {
		t.Errorf("pairing after rejected requests = %+v, want revealed", p)
	}
	// A valid approval still succeeds afterwards.
	rec = e.do(http.MethodPost, pairingDecisionPath(pairingID),
		`{"decision":"approve","code":"`+code+`"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Errorf("valid approve after validation errors = %d %s", rec.Code, rec.Body.String())
	}
}
