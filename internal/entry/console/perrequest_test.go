package consoleentry

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/store"
)

// rfcSignOpts describes one RFC 9421 test signature.
type rfcSignOpts struct {
	method        string
	path          string
	query         string
	body          string
	authorization string
	keyID         string
	alg           string
	tag           string
	nonce         string
	created       int64
	sigKind       string // "" / "raw" (r||s 64B) or "der"
	comps         []string
	digestFor     string // compute Content-Digest over this instead of body
}

// rfcSignedHeaders builds the Signature-Input / Signature (and, when covered,
// Content-Digest) headers for an RFC 9421 Console request exactly as the
// server rebuilds the signature base.
func rfcSignedHeaders(t *testing.T, key *ecdsa.PrivateKey, o rfcSignOpts) header {
	t.Helper()
	comps := o.comps
	if comps == nil {
		comps = []string{"@method", "@authority", "@path"}
		if o.query != "" {
			comps = append(comps, "@query")
		}
		if o.body != "" {
			comps = append(comps, "content-digest")
		}
		if o.authorization != "" {
			comps = append(comps, "authorization")
		}
	}
	h := header{}
	digest := ""
	for _, c := range comps {
		if c == "content-digest" {
			src := o.body
			if o.digestFor != "" {
				src = o.digestFor
			}
			sum := sha256.Sum256([]byte(src))
			digest = "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
			h["Content-Digest"] = digest
		}
	}
	compVal := func(name string) string {
		switch name {
		case "@method":
			return o.method
		case "@authority":
			return testHost
		case "@path":
			return o.path
		case "@query":
			return "?" + o.query
		case "content-digest":
			return digest
		case "authorization":
			return o.authorization
		}
		return ""
	}
	compsText := "("
	for i, c := range comps {
		if i > 0 {
			compsText += " "
		}
		compsText += `"` + c + `"`
	}
	compsText += ")"
	paramsText := fmt.Sprintf(`;created=%d;nonce="%s";keyid="%s";alg="%s";tag="%s"`,
		o.created, o.nonce, o.keyID, o.alg, o.tag)
	var base strings.Builder
	for _, c := range comps {
		base.WriteString(`"` + c + `": ` + compVal(c) + "\n")
	}
	base.WriteString(`"@signature-params": ` + compsText + paramsText)
	sum := sha256.Sum256([]byte(base.String()))
	var sigB64 string
	if o.sigKind == "der" {
		der, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		sigB64 = base64.StdEncoding.EncodeToString(der)
	} else {
		r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		sig := make([]byte, 64)
		copy(sig[32-len(r.Bytes()):32], r.Bytes())
		copy(sig[64-len(s.Bytes()):64], s.Bytes())
		sigB64 = base64.StdEncoding.EncodeToString(sig)
	}
	h["Signature-Input"] = "sig1=" + compsText + paramsText
	h["Signature"] = "sig1=:" + sigB64 + ":"
	return h
}

// signDPoPWithATH builds a DPoP proof JWT (ES256 raw r||s) for the given
// method / htu / iat / jti with an optional nonce and ath claim.
func signDPoPWithATH(t *testing.T, key *ecdsa.PrivateKey, htm, htu string, iat int64, jti, nonce, ath string) string {
	t.Helper()
	x := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.X.Bytes()))
	y := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.Y.Bytes()))
	hdr := `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `"}}`
	claims := map[string]any{"jti": jti, "htm": htm, "htu": htu, "iat": iat}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if ath != "" {
		claims["ath"] = ath
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal DPoP claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString([]byte(hdr)) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sig := make([]byte, 64)
	copy(sig[32-len(r.Bytes()):32], r.Bytes())
	copy(sig[64-len(s.Bytes()):64], s.Bytes())
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func accessTokenATH(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func mergeHeader(base header, extra header) header {
	out := header{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func (e *consoleEnv) sessionCount() int {
	e.t.Helper()
	list, err := e.st.ListConsoleSessions(e.ctx, testAdminID)
	if err != nil {
		e.t.Fatalf("ListConsoleSessions: %v", err)
	}
	return len(list)
}

func (e *consoleEnv) insertAccessToken(id, raw, audience, cnfJKT string, now, expires int64) {
	e.t.Helper()
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: id, TokenHash: testSHA256Hex(raw), TokenType: store.TokenTypeAccess,
		PrincipalID: testAdminID, Audience: audience, Scope: audience, CnfJKT: cnfJKT,
		IssuedAt: now, ExpiresAt: expires,
	}); err != nil {
		e.t.Fatalf("InsertToken(%s): %v", id, err)
	}
}

func decodeDetail(t *testing.T, raw string) map[string]any {
	t.Helper()
	if raw == "" {
		return map[string]any{}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("detail_json is not JSON: %v (%s)", err, raw)
	}
	return m
}

// TestPerRequestRFC9421HTTP drives the per-request RFC 9421 device-key
// authentication over HTTP without any Cookie: GET /auth/me, GET /nodes (and
// its @query rule), POST /auth/reauth, POST /auth/device-keys with a body
// re-read by the handler, POST /auth/logout, and every rejection (missing /
// tampered content-digest, DER, suzume-node tag, nonce replay, created outside
// ±60 s). No console_sessions row and no Set-Cookie may appear.
func TestPerRequestRFC9421HTTP(t *testing.T) {
	e := newAdminEnv(t)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	cookieSess := &consoleauth.SessionInfo{ID: ls.body["session"].(map[string]any)["id"].(string), PrincipalID: testAdminID}
	key, spki := deviceKey(t)
	view, f := e.svc.RegisterDeviceKey(e.ctx, cookieSess, "cli", consoleauth.AlgDeviceRFC9421, spki)
	if f != nil {
		t.Fatalf("RegisterDeviceKey: %v", f)
	}
	keyID := crypto.KeyIDFromSPKI(spki)
	if view.KeyID != keyID {
		t.Fatalf("registered key_id = %s, want %s", view.KeyID, keyID)
	}
	now := e.clock.Now().Unix()
	sign := func(o rfcSignOpts) header {
		if o.keyID == "" {
			o.keyID = keyID
		}
		if o.alg == "" {
			o.alg = consoleauth.AlgDeviceRFC9421
		}
		if o.tag == "" {
			o.tag = consoleauth.RFC9421TagConsole
		}
		if o.created == 0 {
			o.created = e.clock.Now().Unix()
		}
		return rfcSignedHeaders(t, key, o)
	}
	sessionsBefore := e.sessionCount()

	// --- GET /auth/me without a Cookie ----------------------------------
	rec := e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-me-0123456789",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("RFC9421 GET /auth/me = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	sessView := body["session"].(map[string]any)
	if sessView["id"] != "" || sessView["auth_method"] != "device_key_rfc9421" {
		t.Fatalf("GET /auth/me session = %v, want ephemeral id \"\" auth_method device_key_rfc9421", sessView)
	}
	if sessionCookie(rec) != nil {
		t.Fatalf("per-request device-key auth must not set a session cookie")
	}

	// --- GET /nodes -------------------------------------------------------
	rec = e.do(http.MethodGet, PathNodes, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathNodes, nonce: "nonce-nodes-01234567",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("RFC9421 GET /nodes = %d %s", rec.Code, rec.Body.String())
	}
	// A query must be covered: signed without @query -> CO_AUT207.
	rec = e.do(http.MethodGet, PathNodes+"?limit=5", "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathNodes, query: "limit=5", nonce: "nonce-nodes-q-012345",
		comps: []string{"@method", "@authority", "@path"},
	}))
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT207" {
		t.Fatalf("query not covered = %d %s, want 401 CO_AUT207", rec.Code, rec.Body.String())
	}
	// Successful auth clears the failure counter; covered @query -> 200.
	rec = e.do(http.MethodGet, PathNodes+"?limit=5", "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathNodes, query: "limit=5", nonce: "nonce-nodes-q-012346",
		comps: []string{"@method", "@authority", "@path", "@query"},
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("covered query = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// --- POST /auth/reauth (body signed, no Cookie, no CSRF headers) -----
	e.clock.Advance(30 * time.Second)
	reauthBody := fmt.Sprintf(`{"action_scope":"keys.manage","target_id":"new","mfa_proof":{"method":"totp","code":%q}}`,
		totpAt(secret, e.clock.Now()))
	rec = e.do(http.MethodPost, PathReauth, reauthBody, sign(rfcSignOpts{
		method: http.MethodPost, path: PathReauth, body: reauthBody, nonce: "nonce-reauth-0123456",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("RFC9421 POST /auth/reauth = %d %s", rec.Code, rec.Body.String())
	}
	reauthToken := decodeBody(t, rec)["reauth_token"].(string)
	if reauthToken == "" {
		t.Fatalf("reauth returned no token: %s", rec.Body.String())
	}

	// --- POST /auth/device-keys (body re-read by the handler) -> 201 ----
	_, newSPKI := deviceKey(t)
	newKeyID := crypto.KeyIDFromSPKI(newSPKI)
	regBody := deviceKeyRegisterBody(t, consoleauth.AlgDeviceDPoP, base64.StdEncoding.EncodeToString(newSPKI), "issued-via-rfc9421")
	rec = e.do(http.MethodPost, PathDeviceKeys, regBody, mergeHeader(sign(rfcSignOpts{
		method: http.MethodPost, path: PathDeviceKeys, body: regBody, nonce: "nonce-reg-0123456789",
	}), header{consoleauth.ReauthHeaderName: reauthToken}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("RFC9421 POST /auth/device-keys = %d %s, want 201", rec.Code, rec.Body.String())
	}
	regView := decodeBody(t, rec)
	newCredID, _ := regView["id"].(string)
	if regView["key_id"] != newKeyID || regView["type"] != "device_key" {
		t.Fatalf("registered view = %v", regView)
	}

	// --- audit: auth_method + key_id of the authenticating device key ----
	rows, err := e.st.ListAuditLogs(e.ctx, 500)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	sawDeviceKeyRegisterAudit := false
	for _, row := range rows {
		if row.Action != audit.ActionConsoleDeviceKeyRegistered || row.TargetID != newCredID {
			continue
		}
		sawDeviceKeyRegisterAudit = true
		detail := decodeDetail(t, row.DetailJSON)
		if row.ActorID != testAdminID || row.Outcome != audit.OutcomeSuccess {
			t.Errorf("audit row = %+v", row.AuditLog)
		}
		if detail["auth_method"] != "device_key_rfc9421" {
			t.Errorf("audit auth_method = %v, want device_key_rfc9421 (%s)", detail["auth_method"], row.DetailJSON)
		}
		if detail["key_id"] != keyID {
			t.Errorf("audit key_id = %v, want the authenticating key %s (%s)", detail["key_id"], keyID, row.DetailJSON)
		}
		if detail["target_key_id"] != newKeyID {
			t.Errorf("audit target_key_id = %v, want the new key %s (%s)", detail["target_key_id"], newKeyID, row.DetailJSON)
		}
		// No public key bytes, no TOTP code and no reauth token in the audit detail.
		for _, forbidden := range []string{
			base64.StdEncoding.EncodeToString(spki),
			base64.StdEncoding.EncodeToString(newSPKI),
			reauthToken,
			totpAt(secret, e.clock.Now()),
			reauthBody,
		} {
			if strings.Contains(row.DetailJSON, forbidden) {
				t.Errorf("audit detail leaks secret/public-key material: %s", row.DetailJSON)
			}
		}
	}
	if !sawDeviceKeyRegisterAudit {
		t.Fatalf("no console.device_key.registered audit row for %s", newCredID)
	}

	// The cookie-session registration of the first key recorded session_cookie.
	sawCookieAudit := false
	for _, row := range rows {
		if row.Action == audit.ActionConsoleDeviceKeyRegistered && row.TargetID == view.ID {
			sawCookieAudit = true
			detail := decodeDetail(t, row.DetailJSON)
			if detail["auth_method"] != "session_cookie" || detail["key_id"] != keyID || detail["target_key_id"] != nil {
				t.Errorf("cookie registration audit detail = %s", row.DetailJSON)
			}
		}
	}
	if !sawCookieAudit {
		t.Fatalf("no console.device_key.registered audit row for the cookie-registered key %s", view.ID)
	}

	// --- POST /auth/logout without a session row is a safe no-op ---------
	rec = e.do(http.MethodPost, PathLogout, "", sign(rfcSignOpts{
		method: http.MethodPost, path: PathLogout, nonce: "nonce-logout-0123456",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("RFC9421 POST /auth/logout = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if sessionCookie(rec) != nil {
		t.Fatalf("device-key logout must not emit Set-Cookie")
	}
	if sc := rec.Header().Values("Set-Cookie"); len(sc) != 0 {
		t.Fatalf("device-key logout must not emit Set-Cookie, got %v", sc)
	}

	// --- rejections -------------------------------------------------------
	// After every rejection a valid request clears the failure counter.
	clearFailures := func(tag string) {
		t.Helper()
		ok := e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
			method: http.MethodGet, path: PathMe, nonce: "nonce-clear-" + tag,
		}))
		if ok.Code != http.StatusOK {
			t.Fatalf("clearing request = %d %s", ok.Code, ok.Body.String())
		}
	}
	rejectSeq := 0
	reject := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT207" {
			t.Fatalf("%s = %d %s, want 401 CO_AUT207", name, rec.Code, rec.Body.String())
		}
		rejectSeq++
		clearFailures(fmt.Sprintf("%02d-abcdef0123456789", rejectSeq))
	}
	bodyForPOST := `{"action_scope":"keys.manage","target_id":"new","mfa_proof":{"method":"totp","code":"000000"}}`
	// Missing content-digest coverage with a body.
	reject("missing content-digest coverage", e.do(http.MethodPost, PathReauth, bodyForPOST, sign(rfcSignOpts{
		method: http.MethodPost, path: PathReauth, body: bodyForPOST, nonce: "nonce-nodigest-012345",
		comps: []string{"@method", "@authority", "@path"},
	})))
	// Content-Digest does not match the body (digest computed over other bytes).
	reject("content-digest mismatch", e.do(http.MethodPost, PathReauth, bodyForPOST, sign(rfcSignOpts{
		method: http.MethodPost, path: PathReauth, body: bodyForPOST, digestFor: `{"other":true}`,
		nonce: "nonce-baddigest-012345",
	})))
	// DER signature.
	reject("DER signature", e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-der-0123456789", sigKind: "der",
	})))
	// suzume-node tag.
	reject("suzume-node tag", e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-node-012345678", tag: consoleauth.RFC9421TagNode,
	})))
	// ed25519 alg.
	reject("ed25519 alg", e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-ed-0123456789", alg: "ed25519",
	})))
	// created outside ±60 s (past and future).
	reject("created too old", e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-old-0123456789", created: now - 120,
	})))
	// The failure counter is now at 6 without an intervening success? clearFailures
	// after each rejection keeps it at 0, so this future-created case must return
	// CO_AUT207 as well.
	reject("created in the future", e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-future-0123456", created: now + 120,
	})))
	// Nonce replay: reuse a nonce that already succeeded above.
	reject("nonce replay", e.do(http.MethodGet, PathMe, "", sign(rfcSignOpts{
		method: http.MethodGet, path: PathMe, nonce: "nonce-me-0123456789",
	})))

	// A signed request whose body exceeds the 64 KiB bound -> 413 SV_REQ501
	// (the middleware bounds the body it reads for content-digest).
	huge := `{"alg":"ES256","public_key":"` + strings.Repeat("A", 70*1024) + `"}`
	rec = e.do(http.MethodPost, PathDeviceKeys, huge, header{
		"Signature-Input": `sig1=("@method" "@authority" "@path" "content-digest");created=1;nonce="nonce-huge-0123456789";keyid="` + keyID + `";alg="` + consoleauth.AlgDeviceRFC9421 + `";tag="` + consoleauth.RFC9421TagConsole + `"`,
		"Signature":       "sig1=:" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":",
	})
	if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec) != "SV_REQ501" {
		t.Fatalf("oversized signed body = %d %s, want 413 SV_REQ501", rec.Code, rec.Body.String())
	}

	// No session row was created by any per-request request.
	if got := e.sessionCount(); got != sessionsBefore {
		t.Fatalf("console_sessions count = %d, want %d (per-request auth must not create sessions)", got, sessionsBefore)
	}
}

// TestPerRequestDPoPAndAccessTokenHTTP drives the per-request DPoP device-key
// authentication over HTTP: the two-step 401 CO_AUT208 DPoP-Nonce challenge and
// retry, and the Authorization: DPoP <aud=console token> binding through ath
// (constant time) and cnf.jkt (matching token accepted, mismatches rejected).
func TestPerRequestDPoPAndAccessTokenHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	cookieSess := &consoleauth.SessionInfo{ID: ls.body["session"].(map[string]any)["id"].(string), PrincipalID: testAdminID}
	key, spki := deviceKey(t)
	view, f := e.svc.RegisterDeviceKey(e.ctx, cookieSess, "phone", consoleauth.AlgDeviceDPoP, spki)
	if f != nil {
		t.Fatalf("RegisterDeviceKey DPoP: %v", f)
	}
	jkt := expectedDeviceKeyJKT(key)
	if view.JKT != jkt {
		t.Fatalf("registered jkt = %s, want %s", view.JKT, jkt)
	}
	sessionsBefore := e.sessionCount()
	meURL := testOrigin + PathMe

	// Missing nonce -> 401 CO_AUT208 retryable + DPoP-Nonce, no cookie.
	proof := signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-1", "", "")
	rec := e.do(http.MethodGet, PathMe, "", header{"DPoP": proof})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT208" || decodeBody(t, rec)["retryable"] != true {
		t.Fatalf("DPoP without nonce = %d %s, want 401 CO_AUT208 retryable", rec.Code, rec.Body.String())
	}
	nonce := rec.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatalf("DPoP-Nonce response header is missing")
	}
	// Retry with the server nonce -> 200 ephemeral session.
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-2", nonce, "")
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof})
	if rec.Code != http.StatusOK {
		t.Fatalf("DPoP per-request GET /auth/me = %d %s", rec.Code, rec.Body.String())
	}
	sessView := decodeBody(t, rec)["session"].(map[string]any)
	if sessView["id"] != "" || sessView["auth_method"] != "device_key_dpop" {
		t.Fatalf("DPoP ephemeral session = %v", sessView)
	}
	if sessionCookie(rec) != nil {
		t.Fatalf("per-request DPoP auth must not set a session cookie")
	}
	if got := e.sessionCount(); got != sessionsBefore {
		t.Fatalf("console_sessions count = %d, want %d", got, sessionsBefore)
	}

	// --- Authorization: DPoP <aud=console token> -------------------------
	now := e.clock.Now().Unix()
	rawToken := "console-access-token-bound-0123456789"
	e.insertAccessToken("tok_console_bound", rawToken, "console", jkt, now, now+600)
	ath := accessTokenATH(rawToken)
	nextNonce := func(tag string) string {
		t.Helper()
		p := signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-"+tag+"-0", "", "")
		r := e.do(http.MethodGet, PathMe, "", header{"DPoP": p})
		if r.Code != http.StatusUnauthorized || errorCode(t, r) != "CO_AUT208" {
			t.Fatalf("nonce challenge(%s) = %d %s", tag, r.Code, r.Body.String())
		}
		n := r.Header().Get("DPoP-Nonce")
		if n == "" {
			t.Fatalf("nonce challenge(%s) returned no DPoP-Nonce", tag)
		}
		return n
	}

	nonce = nextNonce("ok")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-3", nonce, ath)
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP " + rawToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("Authorization: DPoP bound token = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["session"].(map[string]any)["auth_method"] != "device_key_dpop" {
		t.Fatalf("DPoP token-bound auth_method = %s", rec.Body.String())
	}

	// Wrong ath -> 401 CO_AUT206.
	nonce = nextNonce("badath")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-4", nonce, accessTokenATH("other-token"))
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP " + rawToken})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT206" {
		t.Fatalf("wrong ath = %d %s, want 401 CO_AUT206", rec.Code, rec.Body.String())
	}
	// Missing ath -> 401 CO_AUT206.
	nonce = nextNonce("noath")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-5", nonce, "")
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP " + rawToken})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT206" {
		t.Fatalf("missing ath = %d %s, want 401 CO_AUT206", rec.Code, rec.Body.String())
	}
	// cnf.jkt mismatch (token bound to another key) -> 401 CO_AUT206.
	otherRaw := "console-access-token-other-jkt-0123456789"
	e.insertAccessToken("tok_console_otherjkt", otherRaw, "console", "other-jkt", now, now+600)
	nonce = nextNonce("cnf")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-6", nonce, accessTokenATH(otherRaw))
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP " + otherRaw})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT206" {
		t.Fatalf("cnf.jkt mismatch = %d %s, want 401 CO_AUT206", rec.Code, rec.Body.String())
	}
	// Wrong audience (mcp) -> 401 CO_AUT206.
	mcpRaw := "mcp-access-token-not-console-01234567"
	e.insertAccessToken("tok_mcp_aud", mcpRaw, "mcp", jkt, now, now+600)
	nonce = nextNonce("aud")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-7", nonce, accessTokenATH(mcpRaw))
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP " + mcpRaw})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT206" {
		t.Fatalf("mcp audience = %d %s, want 401 CO_AUT206", rec.Code, rec.Body.String())
	}
	// Authorization: DPoP without a token -> 401 CO_AUT206 even with a valid proof.
	nonce = nextNonce("emptytok")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-8", nonce, "")
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP"})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT206" {
		t.Fatalf("Authorization: DPoP without token = %d %s, want 401 CO_AUT206", rec.Code, rec.Body.String())
	}
	// Authorization: DPoP with an unknown token -> 401 CO_AUT206.
	unknownRaw := "unknown-console-access-token-0123456789"
	nonce = nextNonce("unknown")
	proof = signDPoPWithATH(t, key, http.MethodGet, meURL, e.clock.Now().Unix(), "jti-pr-9", nonce, accessTokenATH(unknownRaw))
	rec = e.do(http.MethodGet, PathMe, "", header{"DPoP": proof, "Authorization": "DPoP " + unknownRaw})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT206" {
		t.Fatalf("unknown token = %d %s, want 401 CO_AUT206", rec.Code, rec.Body.String())
	}

	// --- POST /console/v0/auth/logout (DPoP-signed, no Cookie) ----------
	// Device-key logout is a safe no-op and must not emit any Set-Cookie.
	nonce = nextNonce("logout")
	proof = signDPoPWithATH(t, key, http.MethodPost, testOrigin+PathLogout,
		e.clock.Now().Unix(), "jti-pr-10-logout", nonce, "")
	rec = e.do(http.MethodPost, PathLogout, "", header{"DPoP": proof})
	if rec.Code != http.StatusOK {
		t.Fatalf("DPoP POST %s = %d %s, want 200", PathLogout, rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["logged_out"] != true {
		t.Fatalf("DPoP POST %s body = %s, want logged_out true", PathLogout, rec.Body.String())
	}
	if sessionCookie(rec) != nil {
		t.Fatalf("device-key logout must not emit Set-Cookie")
	}
	if sc := rec.Header().Values("Set-Cookie"); len(sc) != 0 {
		t.Fatalf("device-key logout must not emit Set-Cookie, got %v", sc)
	}
	if got := e.sessionCount(); got != sessionsBefore {
		t.Fatalf("console_sessions count = %d, want %d", got, sessionsBefore)
	}
}

// TestMixedAuthenticationRejectedHTTP checks that Cookie + any device-key
// header, and RFC 9421 + DPoP without a Cookie, are refused immediately with
// 400 SV_REQ102; Authorization: Bearer stays 403 CO_AUT201 even when combined;
// and Cookie CSRF verification still answers 403 CO_AUT203.
func TestMixedAuthenticationRejectedHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	cookieSess := &consoleauth.SessionInfo{ID: ls.body["session"].(map[string]any)["id"].(string), PrincipalID: testAdminID}
	key, spki := deviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, cookieSess, "cli", consoleauth.AlgDeviceRFC9421, spki); f != nil {
		t.Fatalf("RegisterDeviceKey RFC: %v", f)
	}
	dpopKey, dpopSPKI := deviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, cookieSess, "phone", consoleauth.AlgDeviceDPoP, dpopSPKI); f != nil {
		t.Fatalf("RegisterDeviceKey DPoP: %v", f)
	}
	rfcKeyID := crypto.KeyIDFromSPKI(spki)
	now := e.clock.Now().Unix()
	rfcHdr := rfcSignedHeaders(t, key, rfcSignOpts{
		method: http.MethodGet, path: PathMe, keyID: rfcKeyID, alg: consoleauth.AlgDeviceRFC9421,
		tag: consoleauth.RFC9421TagConsole, nonce: "nonce-mixed-01234567", created: now,
	})
	dpopProof := signDPoPWithATH(t, dpopKey, http.MethodGet, testOrigin+PathMe, now, "jti-mixed-1", "", "")

	wantMixed := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
			t.Fatalf("%s = %d %s, want 400 SV_REQ102", name, rec.Code, rec.Body.String())
		}
	}
	// Cookie + RFC 9421 (even a perfectly signed request).
	wantMixed("cookie + RFC 9421", e.do(http.MethodGet, PathMe, "", rfcHdr, ls.cookie))
	// Cookie + DPoP.
	wantMixed("cookie + DPoP", e.do(http.MethodGet, PathMe, "", header{"DPoP": dpopProof}, ls.cookie))
	// Cookie + Authorization: DPoP (alone and together with the DPoP header).
	wantMixed("cookie + Authorization: DPoP", e.do(http.MethodGet, PathMe, "",
		header{"Authorization": "DPoP console-token-mixed-012345"}, ls.cookie))
	wantMixed("cookie + DPoP + Authorization: DPoP", e.do(http.MethodGet, PathMe, "",
		header{"DPoP": dpopProof, "Authorization": "DPoP console-token-mixed-012345"}, ls.cookie))
	// Cookie + only Signature-Input.
	wantMixed("cookie + Signature-Input only", e.do(http.MethodGet, PathMe, "",
		header{"Signature-Input": rfcHdr["Signature-Input"]}, ls.cookie))
	// RFC 9421 + DPoP without a Cookie is equally ambiguous.
	wantMixed("RFC 9421 + DPoP", e.do(http.MethodGet, PathMe, "",
		header{"Signature-Input": rfcHdr["Signature-Input"], "Signature": rfcHdr["Signature"], "DPoP": dpopProof}))

	// The Cookie path itself is unchanged: GET /auth/me with the Cookie -> 200,
	// and an unsafe method without CSRF headers -> 403 CO_AUT203.
	rec := e.do(http.MethodGet, PathMe, "", nil, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie GET /auth/me = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, PathDeviceKeys, `{}`, nil, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT203" {
		t.Fatalf("cookie POST without CSRF = %d %s, want 403 CO_AUT203", rec.Code, rec.Body.String())
	}

	// Authorization: Bearer (a token that resolves) stays 403 CO_AUT201 before
	// the mixed check, even together with a Cookie or device-key headers.
	rawToken := "ai-device-key-token-0123456789abcdef"
	e.insertAccessToken("tok_ai_mixed", rawToken, "mcp", "", now, now+3600)
	wantBearer := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT201" {
			t.Fatalf("%s = %d %s, want 403 CO_AUT201", name, rec.Code, rec.Body.String())
		}
	}
	wantBearer("Bearer alone", e.do(http.MethodGet, PathMe, "", header{"Authorization": "Bearer " + rawToken}))
	wantBearer("Bearer + cookie", e.do(http.MethodGet, PathMe, "", header{"Authorization": "Bearer " + rawToken}, ls.cookie))
	wantBearer("Bearer + DPoP", e.do(http.MethodGet, PathMe, "",
		header{"Authorization": "Bearer " + rawToken, "DPoP": dpopProof}))
	wantBearer("Bearer + RFC 9421", e.do(http.MethodGet, PathMe, "",
		mergeHeader(rfcHdr, header{"Authorization": "Bearer " + rawToken})))
	wantBearer("Bearer + cookie + DPoP", e.do(http.MethodGet, PathMe, "",
		header{"Authorization": "Bearer " + rawToken, "DPoP": dpopProof}, ls.cookie))
}

// TestPerRequestReauthBindingHTTP covers reauth under per-request device-key
// authentication over HTTP: a device-key proof is never an mfa_proof; a TOTP
// reauth token issued under key A registers a new key with key A (201), is
// refused with another device key (403 CO_AUT202), is refused by a Cookie
// session, and is single-use (403 CO_AUT202); a Cookie-session reauth token is
// refused under a device key. The same flow works with DPoP-authenticated
// requests and records auth_method/key_id in the audit log.
func TestPerRequestReauthBindingHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	sess := &consoleauth.SessionInfo{ID: ls.body["session"].(map[string]any)["id"].(string), PrincipalID: testAdminID}

	// Key A: RFC 9421. Key D: DPoP.
	keyA, spkiA := deviceKey(t)
	viewA, f := e.svc.RegisterDeviceKey(e.ctx, sess, "laptop", consoleauth.AlgDeviceRFC9421, spkiA)
	if f != nil {
		t.Fatalf("RegisterDeviceKey A: %v", f)
	}
	keyAID := crypto.KeyIDFromSPKI(spkiA)
	keyD, spkiD := deviceKey(t)
	viewD, f := e.svc.RegisterDeviceKey(e.ctx, sess, "phone", consoleauth.AlgDeviceDPoP, spkiD)
	if f != nil {
		t.Fatalf("RegisterDeviceKey D: %v", f)
	}
	if want := expectedDeviceKeyJKT(keyD); viewD.JKT != want {
		t.Fatalf("registered DPoP key jkt = %s, want %s", viewD.JKT, want)
	}

	// --- RFC 9421 signed requests as key A --------------------------------
	signA := func(method, path, body, nonce string, extra header) header {
		t.Helper()
		h := rfcSignedHeaders(t, keyA, rfcSignOpts{
			method: method, path: path, body: body, keyID: keyAID, alg: consoleauth.AlgDeviceRFC9421,
			tag: consoleauth.RFC9421TagConsole, nonce: nonce, created: e.clock.Now().Unix(),
		})
		return mergeHeader(h, extra)
	}
	// Device-key proof as mfa_proof is refused (400 SV_REQ102).
	for i, method := range []string{"device_key_rfc9421", "device_key_dpop"} {
		e.clock.Advance(30 * time.Second)
		badBody := fmt.Sprintf(`{"action_scope":"keys.manage","target_id":"new","mfa_proof":{"method":%q}}`, method)
		rec := e.do(http.MethodPost, PathReauth, badBody, signA(http.MethodPost, PathReauth, badBody, fmt.Sprintf("nonce-mfa-bad-%02d", i), nil))
		if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
			t.Fatalf("reauth mfa_proof %s = %d %s, want 400 SV_REQ102", method, rec.Code, rec.Body.String())
		}
	}

	// TOTP reauth under key A -> reauth token bound to (principal, key_id A).
	issueViaA := func(nonce string) string {
		t.Helper()
		e.clock.Advance(30 * time.Second)
		body := fmt.Sprintf(`{"action_scope":"keys.manage","target_id":"new","mfa_proof":{"method":"totp","code":%q}}`,
			totpAt(secret, e.clock.Now()))
		rec := e.do(http.MethodPost, PathReauth, body, signA(http.MethodPost, PathReauth, body, nonce, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("reauth via key A (%s) = %d %s", nonce, rec.Code, rec.Body.String())
		}
		tok, _ := decodeBody(t, rec)["reauth_token"].(string)
		if tok == "" {
			t.Fatalf("reauth via key A returned no token")
		}
		return tok
	}
	tokenA := issueViaA("nonce-reauth-a-0123456")

	// Register a new key B with the same key A + tokenA -> 201.
	_, spkiB := deviceKey(t)
	keyBID := crypto.KeyIDFromSPKI(spkiB)
	regB := deviceKeyRegisterBody(t, consoleauth.AlgDeviceDPoP, base64.StdEncoding.EncodeToString(spkiB), "key-b")
	rec := e.do(http.MethodPost, PathDeviceKeys, regB,
		signA(http.MethodPost, PathDeviceKeys, regB, "nonce-reg-b-0123456789", header{consoleauth.ReauthHeaderName: tokenA}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("device-keys with key A + tokenA = %d %s, want 201", rec.Code, rec.Body.String())
	}
	credB, _ := decodeBody(t, rec)["id"].(string)

	// The same token again with key A -> 403 CO_AUT202 (single use).
	rec = e.do(http.MethodPost, PathDeviceKeys, regB,
		signA(http.MethodPost, PathDeviceKeys, regB, "nonce-reg-b-reuse-0123", header{consoleauth.ReauthHeaderName: tokenA}))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("reused reauth with key A = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// A fresh tokenA2 presented with the DPoP key D -> 403 CO_AUT202
	// (another key_id), and the wrong-key attempt does not consume it.
	tokenA2 := issueViaA("nonce-reauth-a2-0123456")
	dpopNonce := func(tag string) string {
		t.Helper()
		proof := signDPoPWithATH(t, keyD, http.MethodPost, testOrigin+PathReauth, e.clock.Now().Unix(), "jti-"+tag+"-0", "", "")
		rec := e.do(http.MethodPost, PathReauth, "", header{"DPoP": proof})
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT208" {
			t.Fatalf("DPoP nonce challenge(%s) = %d %s", tag, rec.Code, rec.Body.String())
		}
		n := rec.Header().Get("DPoP-Nonce")
		if n == "" {
			t.Fatalf("DPoP nonce challenge(%s) returned no DPoP-Nonce", tag)
		}
		return n
	}
	_, spkiC := deviceKey(t)
	regC := deviceKeyRegisterBody(t, consoleauth.AlgDeviceDPoP, base64.StdEncoding.EncodeToString(spkiC), "key-c")
	rec = e.do(http.MethodPost, PathDeviceKeys, regC,
		header{"DPoP": signDPoPWithATH(t, keyD, http.MethodPost, testOrigin+PathDeviceKeys, e.clock.Now().Unix(), "jti-cross-1", dpopNonce("cross1"), ""),
			consoleauth.ReauthHeaderName: tokenA2})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("key A reauth token used with key D = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// The wrong-key refusal did not consume tokenA2: key A can still use it.
	rec = e.do(http.MethodPost, PathDeviceKeys, regC,
		signA(http.MethodPost, PathDeviceKeys, regC, "nonce-reg-c-0123456789", header{consoleauth.ReauthHeaderName: tokenA2}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tokenA2 with its own key A after wrong-key refusal = %d %s, want 201", rec.Code, rec.Body.String())
	}

	// --- DPoP-authenticated reauth and registration ------------------------
	e.clock.Advance(30 * time.Second)
	reauthD := fmt.Sprintf(`{"action_scope":"keys.manage","target_id":"new","mfa_proof":{"method":"totp","code":%q}}`,
		totpAt(secret, e.clock.Now()))
	nD := dpopNonce("reauthd")
	proofD := signDPoPWithATH(t, keyD, http.MethodPost, testOrigin+PathReauth, e.clock.Now().Unix(), "jti-reauth-d", nD, "")
	rec = e.do(http.MethodPost, PathReauth, reauthD, header{"DPoP": proofD})
	if rec.Code != http.StatusOK {
		t.Fatalf("reauth via key D = %d %s", rec.Code, rec.Body.String())
	}
	tokenD, _ := decodeBody(t, rec)["reauth_token"].(string)
	if tokenD == "" {
		t.Fatalf("reauth via key D returned no token")
	}
	_, spkiE := deviceKey(t)
	regE := deviceKeyRegisterBody(t, consoleauth.AlgDeviceRFC9421, base64.StdEncoding.EncodeToString(spkiE), "key-e")
	nD2 := dpopNonce("regd")
	proofD2 := signDPoPWithATH(t, keyD, http.MethodPost, testOrigin+PathDeviceKeys, e.clock.Now().Unix(), "jti-reg-d", nD2, "")
	rec = e.do(http.MethodPost, PathDeviceKeys, regE, header{"DPoP": proofD2, consoleauth.ReauthHeaderName: tokenD})
	if rec.Code != http.StatusCreated {
		t.Fatalf("device-keys via key D + tokenD = %d %s, want 201", rec.Code, rec.Body.String())
	}
	credE, _ := decodeBody(t, rec)["id"].(string)
	// Reuse tokenD with key D -> 403 CO_AUT202.
	nD3 := dpopNonce("regd-reuse")
	proofD3 := signDPoPWithATH(t, keyD, http.MethodPost, testOrigin+PathDeviceKeys, e.clock.Now().Unix(), "jti-reg-d-reuse", nD3, "")
	rec = e.do(http.MethodPost, PathDeviceKeys, regE, header{"DPoP": proofD3, consoleauth.ReauthHeaderName: tokenD})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("reused tokenD via key D = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// --- cross-binding with a Cookie session reauth token ------------------
	cookieToken := e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathDeviceKeys, regE,
		signA(http.MethodPost, PathDeviceKeys, regE, "nonce-cookie-tok-01234", header{consoleauth.ReauthHeaderName: cookieToken}))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("cookie reauth token used with device key A = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// A device-key token cannot be used by the Cookie session either.
	tokenA3 := issueViaA("nonce-reauth-a3-0123456")
	hdrCookie := ls.secureHeaders()
	hdrCookie[consoleauth.ReauthHeaderName] = tokenA3
	rec = e.do(http.MethodPost, PathDeviceKeys, regE, hdrCookie, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("device-key reauth token used with cookie session = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// --- audit: DPoP-authenticated registration carries auth_method/key_id --
	rows, err := e.st.ListAuditLogs(e.ctx, 500)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	checkRegistered := func(targetID, wantMethod, wantKeyID, wantTargetKeyID string) {
		t.Helper()
		for _, row := range rows {
			if row.Action != audit.ActionConsoleDeviceKeyRegistered || row.TargetID != targetID {
				continue
			}
			detail := decodeDetail(t, row.DetailJSON)
			if detail["auth_method"] != wantMethod || detail["key_id"] != wantKeyID {
				t.Errorf("audit target %s detail = %s, want auth_method %s key_id %s", targetID, row.DetailJSON, wantMethod, wantKeyID)
			}
			if wantTargetKeyID != "" && detail["target_key_id"] != wantTargetKeyID {
				t.Errorf("audit target %s target_key_id = %v, want %s (%s)", targetID, detail["target_key_id"], wantTargetKeyID, row.DetailJSON)
			}
			return
		}
		t.Errorf("no registered audit row for %s", targetID)
	}
	checkRegistered(credB, "device_key_rfc9421", viewA.KeyID, keyBID)
	checkRegistered(credE, "device_key_dpop", viewD.KeyID, "")
}
