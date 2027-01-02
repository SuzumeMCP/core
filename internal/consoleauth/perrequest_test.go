package consoleauth

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/store"
)

// signDPoPWithClaims builds a DPoP proof JWT with arbitrary extra claims
// (nonce, ath, ...) signed with ES256 raw r||s.
func signDPoPWithClaims(t *testing.T, key *ecdsa.PrivateKey, jwk string, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": json.RawMessage(jwk)}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	return input + "." + dpopSignature(t, key, input)
}

func accessTokenATH(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// TestAuthenticateDeviceKeyRFC9421PerRequest covers the per-request RFC 9421
// device-key authentication service API: the returned SessionInfo is ephemeral
// (empty ID, KeyID set), no console_sessions row is created, and a replayed
// nonce is refused.
func TestAuthenticateDeviceKeyRFC9421PerRequest(t *testing.T) {
	e := newTestEnv(t, nil)
	key, spki, keyID, _ := testDeviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, testAdminSession(), "cli", AlgDeviceRFC9421, spki); f != nil {
		t.Fatalf("RegisterDeviceKey: %v", f)
	}
	now := e.clock.Now().Unix()
	sign := func(r *http.Request, body []byte, nonce string) {
		r.RemoteAddr = testClientIP
		r.Header.Set("User-Agent", testUA)
		signRFC9421(t, key, r, body, keyID, AlgDeviceRFC9421, RFC9421TagConsole, nonce, now, "", "")
	}

	r := e.newRequest(http.MethodGet, "/console/v0/auth/me", "", "")
	sign(r, nil, "nonce-perreq-16bytes")
	sess, f := e.svc.AuthenticateDeviceKeyRFC9421(e.ctx, r, nil)
	if f != nil {
		t.Fatalf("AuthenticateDeviceKeyRFC9421: %v", f)
	}
	if sess.ID != "" || sess.KeyID != keyID || sess.AuthMethod != AuthMethodDeviceKeyRFC9421 || sess.PrincipalID != testAdminID {
		t.Fatalf("ephemeral session = %+v, want ID \"\" KeyID %s auth_method %s", sess, keyID, AuthMethodDeviceKeyRFC9421)
	}
	if !sess.IsDeviceKey() || sess.AuditAuthMethod() != AuthMethodDeviceKeyRFC9421 {
		t.Fatalf("AuditAuthMethod = %q IsDeviceKey=%v", sess.AuditAuthMethod(), sess.IsDeviceKey())
	}
	sessions, err := e.st.ListConsoleSessions(e.ctx, testAdminID)
	if err != nil {
		t.Fatalf("ListConsoleSessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("per-request device-key auth created %d console_sessions rows, want 0", len(sessions))
	}

	// Same nonce again (fresh signature) -> 401 CO_AUT207.
	r2 := e.newRequest(http.MethodGet, "/console/v0/auth/me", "", "")
	sign(r2, nil, "nonce-perreq-16bytes")
	if _, f := e.svc.AuthenticateDeviceKeyRFC9421(e.ctx, r2, nil); f == nil || f.Err.Code != "CO_AUT207" {
		t.Fatalf("nonce replay = %v, want CO_AUT207", f)
	}
}

// TestAuthenticateDeviceKeyDPoPPerRequest covers the per-request DPoP
// device-key authentication service API: the two-step DPoP-Nonce challenge, the
// ephemeral SessionInfo, and the Authorization: DPoP access-token binding (ath
// in constant time + cnf.jkt).
func TestAuthenticateDeviceKeyDPoPPerRequest(t *testing.T) {
	e := newTestEnv(t, nil)
	key, spki, _, jkt := testDeviceKey(t)
	view, f := e.svc.RegisterDeviceKey(e.ctx, testAdminSession(), "phone", AlgDeviceDPoP, spki)
	if f != nil {
		t.Fatalf("RegisterDeviceKey: %v", f)
	}
	if view.JKT != jkt {
		t.Fatalf("registered jkt = %s, want %s", view.JKT, jkt)
	}
	jwk := jwkJSON(&key.PublicKey, false)
	now := e.clock.Now().Unix()
	htu := testOrigin + "/console/v0/auth/me"
	proof := func(jti, nonce, ath string) string {
		claims := map[string]any{"jti": jti, "htm": "GET", "htu": htu, "iat": now}
		if nonce != "" {
			claims["nonce"] = nonce
		}
		if ath != "" {
			claims["ath"] = ath
		}
		return signDPoPWithClaims(t, key, jwk, claims)
	}
	req := func() *http.Request { return e.newRequest(http.MethodGet, "/console/v0/auth/me", "", "") }

	// Missing nonce -> CO_AUT208 + a fresh DPoP-Nonce.
	sess, nonce, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-1", "", ""), "", req())
	if sess != nil || f == nil || f.Err.Code != "CO_AUT208" || nonce == "" {
		t.Fatalf("missing nonce = sess:%v f:%v nonce:%q, want CO_AUT208 + nonce", sess, f, nonce)
	}
	// Retry with the nonce -> ephemeral session.
	sess, nonce, f = e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-1", nonce, ""), "", req())
	if f != nil || nonce != "" {
		t.Fatalf("DPoP per-request auth = %v nonce=%q", f, nonce)
	}
	if sess.ID != "" || sess.KeyID != view.KeyID || sess.AuthMethod != AuthMethodDeviceKeyDPoP {
		t.Fatalf("ephemeral session = %+v", sess)
	}
	sessions, err := e.st.ListConsoleSessions(e.ctx, testAdminID)
	if err != nil {
		t.Fatalf("ListConsoleSessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("per-request DPoP auth created %d console_sessions rows, want 0", len(sessions))
	}
	// jti replay with a fresh nonce -> CO_AUT206.
	if _, _, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-1", e.svc.issueDPoPNonce(e.ctx), ""), "", req()); f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("jti replay = %v, want CO_AUT206", f)
	}
	// Logout of an ephemeral device-key session has no session row to revoke
	// and succeeds as a safe no-op.
	if f := e.svc.Logout(e.ctx, sess); f != nil {
		t.Fatalf("Logout(ephemeral) = %v, want nil", f)
	}

	// --- Authorization: DPoP <aud=console token> bound via ath + cnf.jkt ---
	rawToken := "console-access-token-0123456789abcdef"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_console_dpop", TokenHash: sha256Hex(rawToken), TokenType: store.TokenTypeAccess,
		PrincipalID: testAdminID, Audience: "console", Scope: "console", CnfJKT: jkt,
		IssuedAt: now, ExpiresAt: now + 600,
	}); err != nil {
		t.Fatalf("InsertToken: %v", err)
	}
	ath := accessTokenATH(rawToken)
	// Missing nonce still gives CO_AUT208 (the token binding is checked first and passes).
	if _, nonce2, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-2", "", ath), rawToken, req()); f == nil || f.Err.Code != "CO_AUT208" || nonce2 == "" {
		t.Fatalf("token-bound without nonce = %v nonce=%q, want CO_AUT208", f, nonce2)
	} else {
		sess, nonce3, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-2", nonce2, ath), rawToken, req())
		if f != nil || nonce3 != "" || sess == nil || sess.KeyID != view.KeyID {
			t.Fatalf("token-bound DPoP per-request auth = sess:%v nonce:%q f:%v", sess, nonce3, f)
		}
	}

	// Wrong ath -> CO_AUT206.
	wrongATH := accessTokenATH("another-token")
	if _, _, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-3", nonce, wrongATH), rawToken, req()); f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("wrong ath = %v, want CO_AUT206", f)
	}
	// Missing ath -> CO_AUT206.
	if _, _, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-4", nonce, ""), rawToken, req()); f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("missing ath = %v, want CO_AUT206", f)
	}

	// Token bound to another device key's jkt -> CO_AUT206.
	otherRaw := "console-access-token-other-jkt-0123456789"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_console_other_jkt", TokenHash: sha256Hex(otherRaw), TokenType: store.TokenTypeAccess,
		PrincipalID: testAdminID, Audience: "console", Scope: "console", CnfJKT: "another-jkt",
		IssuedAt: now, ExpiresAt: now + 600,
	}); err != nil {
		t.Fatalf("InsertToken(other jkt): %v", err)
	}
	freshNonce := e.svc.issueDPoPNonce(e.ctx)
	if _, _, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-5", freshNonce, accessTokenATH(otherRaw)), otherRaw, req()); f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("cnf.jkt mismatch = %v, want CO_AUT206", f)
	}
	// Token of another audience (mcp) -> CO_AUT206.
	mcpRaw := "mcp-access-token-0123456789abcdefghij"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_console_mcp_aud", TokenHash: sha256Hex(mcpRaw), TokenType: store.TokenTypeAccess,
		PrincipalID: testAdminID, Audience: "mcp", Scope: "mcp", CnfJKT: jkt,
		IssuedAt: now, ExpiresAt: now + 600,
	}); err != nil {
		t.Fatalf("InsertToken(mcp): %v", err)
	}
	freshNonce = e.svc.issueDPoPNonce(e.ctx)
	if _, _, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-6", freshNonce, accessTokenATH(mcpRaw)), mcpRaw, req()); f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("audience mcp = %v, want CO_AUT206", f)
	}
	// Expired token -> CO_AUT206.
	expiredRaw := "console-access-token-expired-0123456789"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_console_expired", TokenHash: sha256Hex(expiredRaw), TokenType: store.TokenTypeAccess,
		PrincipalID: testAdminID, Audience: "console", Scope: "console", CnfJKT: jkt,
		IssuedAt: now - 1200, ExpiresAt: now - 600,
	}); err != nil {
		t.Fatalf("InsertToken(expired): %v", err)
	}
	freshNonce = e.svc.issueDPoPNonce(e.ctx)
	if _, _, f := e.svc.AuthenticateDeviceKeyDPoP(e.ctx, proof("jti-pr-7", freshNonce, accessTokenATH(expiredRaw)), expiredRaw, req()); f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("expired token = %v, want CO_AUT206", f)
	}
}

// TestReauthDeviceKeyBinding covers the (principal_id, key_id) binding of
// reauth tokens issued under per-request device-key authentication: device-key
// proof is never an mfa_proof, the token row carries key_id (session_id NULL),
// another device key or another principal cannot use it, a Cookie session
// cannot use it, and single use is still enforced.
func TestReauthDeviceKeyBinding(t *testing.T) {
	e := newTestEnv(t, nil)
	secret, _ := GenerateTOTPSecret()
	e.addTOTP(testAdminID, secret)
	_, spkiA, keyIDA, _ := testDeviceKey(t)
	viewA, f := e.svc.RegisterDeviceKey(e.ctx, testAdminSession(), "laptop", AlgDeviceRFC9421, spkiA)
	if f != nil {
		t.Fatalf("RegisterDeviceKey A: %v", f)
	}
	_, spkiB, keyIDB, _ := testDeviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, testAdminSession(), "phone", AlgDeviceDPoP, spkiB); f != nil {
		t.Fatalf("RegisterDeviceKey B: %v", f)
	}
	if viewA.KeyID != keyIDA || keyIDA == keyIDB {
		t.Fatalf("key ids = %s / %s / %s", viewA.KeyID, keyIDA, keyIDB)
	}
	sessA := &SessionInfo{PrincipalID: testAdminID, AuthMethod: AuthMethodDeviceKeyRFC9421, KeyID: keyIDA}
	sessB := &SessionInfo{PrincipalID: testAdminID, AuthMethod: AuthMethodDeviceKeyDPoP, KeyID: keyIDB}
	cookieSess := testAdminSession() // ID cs_test, no KeyID
	proof := func(method string) *MFAProof {
		e.clock.Advance(30 * time.Second)
		if method == "totp" {
			return &MFAProof{Method: "totp", Code: TOTPCodeAt(secret, e.clock.Now())}
		}
		return &MFAProof{Method: method}
	}
	req := func() *http.Request { return e.newRequest(http.MethodPost, "/console/v0/auth/reauth", "", "") }

	// A device-key proof is never accepted as mfa_proof.
	for _, method := range []string{"device_key_rfc9421", "device_key_dpop", "device_key"} {
		if _, f := e.svc.IssueReauth(e.ctx, sessA, ReauthRequest{ActionScope: ScopeKeysManage, TargetID: "new", MFAProof: proof(method)}, req()); f == nil || f.Err.Code != "SV_REQ102" {
			t.Fatalf("mfa_proof %s = %v, want SV_REQ102", method, f)
		}
	}
	// Missing binding (no ID and no KeyID) is refused.
	if _, f := e.svc.IssueReauth(e.ctx, &SessionInfo{PrincipalID: testAdminID}, ReauthRequest{ActionScope: ScopeKeysManage, TargetID: "new", MFAProof: proof("totp")}, req()); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("unbound session issue = %v, want CO_AUT205", f)
	}

	// TOTP on a device-key session -> token bound to (principal, key_id).
	r1, f := e.svc.IssueReauth(e.ctx, sessA, ReauthRequest{ActionScope: ScopeKeysManage, TargetID: "new", MFAProof: proof("totp")}, req())
	if f != nil || r1.Mode != ReauthModeSingleUse {
		t.Fatalf("issue for device key A = %+v, %v", r1, f)
	}
	row, err := e.st.GetReauthTokenByHash(e.ctx, sha256Hex(r1.ReauthToken))
	if err != nil {
		t.Fatalf("GetReauthTokenByHash: %v", err)
	}
	if row.SessionID != "" || row.KeyID != keyIDA || row.AdminPrincipalID != testAdminID {
		t.Fatalf("stored reauth token binding = session %q key %q principal %q, want key %q", row.SessionID, row.KeyID, row.AdminPrincipalID, keyIDA)
	}

	// Another device key and a Cookie session cannot use it (and the refusal
	// does not consume the single-use token).
	if f := e.svc.CheckReauth(e.ctx, sessB, r1.ReauthToken, ScopeKeysManage, "new"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("other device key = %v, want CO_AUT202", f)
	}
	if f := e.svc.CheckReauth(e.ctx, cookieSess, r1.ReauthToken, ScopeKeysManage, "new"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("cookie session with device-key token = %v, want CO_AUT202", f)
	}
	otherPrincipal := &SessionInfo{PrincipalID: "owner_other", AuthMethod: AuthMethodDeviceKeyRFC9421, KeyID: keyIDA}
	if f := e.svc.CheckReauth(e.ctx, otherPrincipal, r1.ReauthToken, ScopeKeysManage, "new"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("other principal = %v, want CO_AUT202", f)
	}
	// Same principal + same key_id -> accepted once, then single-use replay is refused.
	if f := e.svc.CheckReauth(e.ctx, sessA, r1.ReauthToken, ScopeKeysManage, "new"); f != nil {
		t.Fatalf("same key check = %v", f)
	}
	if f := e.svc.CheckReauth(e.ctx, sessA, r1.ReauthToken, ScopeKeysManage, "new"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("single-use replay = %v, want CO_AUT202", f)
	}

	// A Cookie-session token cannot be used by a device-key session.
	e.clock.Advance(30 * time.Second)
	cookieTok := e.loginTOTP(secret, "/console/v0/auth/login")
	cookieInfo := e.sessionInfo(cookieTok)
	rc, f := e.svc.IssueReauth(e.ctx, cookieInfo, ReauthRequest{ActionScope: ScopeKeysManage, TargetID: "new", MFAProof: proof("totp")}, req())
	if f != nil {
		t.Fatalf("issue cookie reauth: %v", f)
	}
	crow, err := e.st.GetReauthTokenByHash(e.ctx, sha256Hex(rc.ReauthToken))
	if err != nil || crow.SessionID != cookieInfo.ID || crow.KeyID != "" {
		t.Fatalf("cookie reauth row = %+v (%v)", crow, err)
	}
	if f := e.svc.CheckReauth(e.ctx, sessA, rc.ReauthToken, ScopeKeysManage, "new"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("device-key session with cookie token = %v, want CO_AUT202", f)
	}
	if f := e.svc.CheckReauth(e.ctx, cookieInfo, rc.ReauthToken, ScopeKeysManage, "new"); f != nil {
		t.Fatalf("cookie session with cookie token = %v", f)
	}

}

// TestAuditIdentityHelper checks the auth_method / key_id mapping used by the
// audit helpers.
func TestAuditIdentityHelper(t *testing.T) {
	cookie := &SessionInfo{ID: "cs_1", AuthMethod: AuthMethodCookieTOTP}
	if got := cookie.AuditAuthMethod(); got != AuditAuthMethodSessionCookie {
		t.Fatalf("cookie AuditAuthMethod = %q, want session_cookie", got)
	}
	if got := (&SessionInfo{ID: "cs_2"}).AuditAuthMethod(); got != AuditAuthMethodSessionCookie {
		t.Fatalf("cookie (no method) AuditAuthMethod = %q, want session_cookie", got)
	}
	dev := &SessionInfo{AuthMethod: AuthMethodDeviceKeyDPoP, KeyID: "sha256:caller"}
	if got := dev.AuditAuthMethod(); got != AuthMethodDeviceKeyDPoP {
		t.Fatalf("device AuditAuthMethod = %q", got)
	}
	// Cookie session: target key_id stays key_id.
	d := WithAuditIdentity(map[string]any{"key_id": "sha256:target", "alg": "ES256"}, cookie.AuditAuthMethod(), cookie.KeyID)
	if d["auth_method"] != "session_cookie" || d["key_id"] != "sha256:target" || d["target_key_id"] != nil {
		t.Fatalf("cookie detail = %v", d)
	}
	// Device-key session: auth key_id becomes key_id, the target is preserved.
	src := map[string]any{"key_id": "sha256:target", "alg": "ES256"}
	d = WithAuditIdentity(src, dev.AuditAuthMethod(), dev.KeyID)
	if d["auth_method"] != AuthMethodDeviceKeyDPoP || d["key_id"] != "sha256:caller" || d["target_key_id"] != "sha256:target" {
		t.Fatalf("device detail = %v", d)
	}
	if src["key_id"] != "sha256:target" {
		t.Fatalf("WithAuditIdentity mutated the input map: %v", src)
	}
	if d["alg"] != "ES256" {
		t.Fatalf("device detail lost alg: %v", d)
	}
}
