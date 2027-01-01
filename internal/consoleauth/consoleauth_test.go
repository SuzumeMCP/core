package consoleauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func testAdminSession() *SessionInfo {
	return &SessionInfo{ID: "cs_test", PrincipalID: testAdminID}
}

func TestTOTPEnrollmentAndLogin(t *testing.T) {
	e := newTestEnv(t, nil)
	sess := testAdminSession()

	begin, f := e.svc.BeginTOTPEnrollment(e.ctx, sess, e.newRequest(http.MethodPost, "/console/v0/auth/totp/enroll/begin", "", ""))
	if f != nil {
		t.Fatalf("BeginTOTPEnrollment: %v", f)
	}
	if begin.Secret == "" || !strings.HasPrefix(begin.OtpauthURI, "otpauth://totp/") {
		t.Fatalf("unexpected enrollment response: %+v", begin)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(begin.Secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	// Pending credential is disabled and encrypted at rest.
	creds, _ := e.st.ListTotpCredentials(e.ctx, testAdminID)
	if len(creds) != 1 || creds[0].Status != "disabled" {
		t.Fatalf("pending TOTP credential = %+v", creds)
	}
	if string(creds[0].SecretEnc) == string(secret) {
		t.Fatalf("TOTP secret stored in plaintext")
	}

	// Wrong first code does not activate; the challenge is single-use.
	challengeID := begin.ChallengeID
	bad := TOTPCodeAt(secret, e.clock.Now().Add(10*30*time.Second))
	if _, f := e.svc.FinishTOTPEnrollment(e.ctx, sess, challengeID, bad); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("FinishTOTPEnrollment(wrong) = %v, want CO_AUT204", f)
	}
	if _, f := e.svc.FinishTOTPEnrollment(e.ctx, sess, challengeID, TOTPCodeAt(secret, e.clock.Now())); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("reused enrollment challenge = %v, want CO_AUT204", f)
	}

	// New enrollment: correct code activates.
	begin2, f := e.svc.BeginTOTPEnrollment(e.ctx, sess, e.newRequest(http.MethodPost, "/x", "", ""))
	if f != nil {
		t.Fatalf("BeginTOTPEnrollment 2: %v", f)
	}
	secret2, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(begin2.Secret)
	view, f := e.svc.FinishTOTPEnrollment(e.ctx, sess, begin2.ChallengeID, TOTPCodeAt(secret2, e.clock.Now()))
	if f != nil || view.Type != "totp" || view.Status != "active" {
		t.Fatalf("FinishTOTPEnrollment = %+v, %v", view, f)
	}

	// The activation step is already used: replaying it must fail.
	code := TOTPCodeAt(secret2, e.clock.Now())
	if _, f := e.svc.LoginTOTP(e.ctx, testAdminNm, code, e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("login with used enrollment step = %v, want CO_AUT204", f)
	}

	// Next step logs in successfully.
	e.clock.Advance(30 * time.Second)
	code = TOTPCodeAt(secret2, e.clock.Now())
	res, f := e.svc.LoginTOTP(e.ctx, testAdminNm, code, e.newRequest(http.MethodPost, "/console/v0/auth/login", "", ""))
	if f != nil {
		t.Fatalf("LoginTOTP: %v", f)
	}
	if res.Session.AuthMethod != AuthMethodCookieTOTP || res.CSRFToken == "" || res.SessionToken == "" {
		t.Fatalf("unexpected login result: %+v", res)
	}
	if res.Preferred != "webauthn" || len(res.Methods) != 4 {
		t.Fatalf("methods = %v preferred=%q", res.Methods, res.Preferred)
	}

	// Same step reuse is rejected (used_totp_step replay protection).
	if _, f := e.svc.LoginTOTP(e.ctx, testAdminNm, code, e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("same-step replay = %v, want CO_AUT204", f)
	}

	// ±1 step inside the window is accepted (current+1).
	e.clock.Advance(30 * time.Second)
	nextStepCode := totpCode(secret2, e.clock.Now().Unix()/totpPeriod+1)
	if _, f := e.svc.LoginTOTP(e.ctx, testAdminNm, nextStepCode, e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")); f != nil {
		t.Fatalf("login with step+1 code: %v", f)
	}
	// Outside ±1 (current-2) is rejected.
	e.clock.Advance(60 * time.Second)
	oldCode := totpCode(secret2, e.clock.Now().Unix()/totpPeriod-2)
	if _, f := e.svc.LoginTOTP(e.ctx, testAdminNm, oldCode, e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("login with step-2 code = %v, want CO_AUT204", f)
	}
}

func TestTOTPLockoutBackoff(t *testing.T) {
	e := newTestEnv(t, nil)
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	e.addTOTP(testAdminID, secret)

	wrong := func() string {
		return totpCode(secret, e.clock.Now().Unix()/totpPeriod+20)
	}
	attempt := func(remote string) *Fault {
		req := e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")
		req.RemoteAddr = remote
		_, f := e.svc.LoginTOTP(e.ctx, testAdminNm, wrong(), req)
		return f
	}
	const ipA = "192.0.2.10:4321"
	const ipB = "192.0.2.99:4321"

	// 5 failures -> each is CO_AUT204; the 6th attempt is locked (429, 60s).
	for i := 0; i < 5; i++ {
		if f := attempt(ipA); f == nil || f.Err.Code != "CO_AUT204" {
			t.Fatalf("failure %d = %v, want CO_AUT204", i+1, f)
		}
	}
	f := attempt(ipA)
	if f == nil || f.Err.Code != "CO_AUT501" || f.RetryAfter != 60 {
		t.Fatalf("6th attempt = %v retry=%d, want CO_AUT501 retry=60", f, retryOf(f))
	}
	// Another IP is not locked: lockout is keyed by (principal_id, IP).
	if f := attempt(ipB); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("other IP = %v, want CO_AUT204 (not locked)", f)
	}

	// Auto release after 60s; failures 6..10 escalate to 120s.
	e.clock.Advance(60 * time.Second)
	if f := attempt(ipA); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("after release = %v, want CO_AUT204", f)
	}
	for i := 0; i < 4; i++ {
		if f := attempt(ipA); f == nil || f.Err.Code != "CO_AUT204" {
			t.Fatalf("failure %d = %v, want CO_AUT204", i+7, f)
		}
	}
	f = attempt(ipA)
	if f == nil || f.Err.Code != "CO_AUT501" || f.RetryAfter != 120 {
		t.Fatalf("10th failure lock = %v retry=%d, want retry=120", f, retryOf(f))
	}

	// Keep escalating: 240, 480, then capped at 900 (15 minutes).
	wantDelays := []int{240, 480, 900, 900}
	for _, want := range wantDelays {
		e.clock.Advance(time.Duration(f.RetryAfter) * time.Second)
		for i := 0; i < 5; i++ {
			if f2 := attempt(ipA); f2 == nil || f2.Err.Code != "CO_AUT204" {
				t.Fatalf("escalation failure = %v, want CO_AUT204", f2)
			}
		}
		f = attempt(ipA)
		if f == nil || f.Err.Code != "CO_AUT501" || f.RetryAfter != want {
			t.Fatalf("lock retry = %d, want %d", retryOf(f), want)
		}
		if want > int(ratelimitMaxBackoff().Seconds()) {
			t.Fatalf("Retry-After %d exceeds the 15 minute cap", want)
		}
	}

	// After the cap passes, a valid code succeeds and clears the bucket.
	e.clock.Advance(time.Duration(f.RetryAfter) * time.Second)
	code := TOTPCodeAt(secret, e.clock.Now())
	if _, f := e.svc.LoginTOTP(e.ctx, testAdminNm, code, e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")); f != nil {
		t.Fatalf("login after lock release: %v", f)
	}
	bucket := lockoutBucket(authKindLogin, testAdminID, e.svc.ipHash(e.newRequest(http.MethodPost, "/x", "", "")))
	if _, ok, err := e.st.GetAuthFailure(e.ctx, bucket, authKindLogin); err != nil || ok {
		t.Fatalf("auth failure row after success: ok=%v err=%v", ok, err)
	}
}

func ratelimitMaxBackoff() time.Duration { return 15 * time.Minute }

func retryOf(f *Fault) int {
	if f == nil {
		return 0
	}
	return f.RetryAfter
}

func TestWebAuthnRegistrationAndLogin(t *testing.T) {
	e := newTestEnv(t, nil)
	sess := testAdminSession()
	auth := newSoftAuthenticator(t, []byte(testAdminID))
	post := func() *http.Request { return e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "") }

	// Register a passkey.
	regBegin, f := e.svc.BeginWebAuthnRegistration(e.ctx, sess, "my passkey", post())
	if f != nil {
		t.Fatalf("BeginWebAuthnRegistration: %v", f)
	}
	if regBegin.PublicKey.AuthenticatorSelection.UserVerification != "required" {
		t.Fatalf("registration UV = %q, want required", regBegin.PublicKey.AuthenticatorSelection.UserVerification)
	}
	chB64, chID := beginChallenge(t, regBegin)
	view, f := e.svc.FinishWebAuthnRegistration(e.ctx, sess, chID, auth.registration(chB64, testOrigin, testHost), "my passkey", post())
	if f != nil || view.Type != "webauthn" || view.Status != "active" {
		t.Fatalf("FinishWebAuthnRegistration = %+v, %v", view, f)
	}

	// Begin login: UV required and the credential is in the allow list.
	loginBegin, f := e.svc.BeginWebAuthnLogin(e.ctx, testAdminNm, post())
	if f != nil {
		t.Fatalf("BeginWebAuthnLogin: %v", f)
	}
	if loginBegin.PublicKey.UserVerification != "required" {
		t.Fatalf("login UV = %q, want required", loginBegin.PublicKey.UserVerification)
	}
	if len(loginBegin.PublicKey.AllowedCredentials) != 1 {
		t.Fatalf("allowed credentials = %d, want 1", len(loginBegin.PublicKey.AllowedCredentials))
	}

	// A wrong credential (different key) fails with CO_AUT204 and consumes the challenge.
	other := newSoftAuthenticator(t, []byte(testAdminID))
	chB64, chID = beginChallenge(t, loginBegin)
	_, f = e.svc.FinishWebAuthnLogin(e.ctx, chID, other.assertion(chB64, testOrigin, testHost), post())
	if f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("login with unknown credential = %v, want CO_AUT204", f)
	}

	// New challenge: valid assertion logs in with cookie_webauthn.
	loginBegin, f = e.svc.BeginWebAuthnLogin(e.ctx, testAdminNm, post())
	if f != nil {
		t.Fatalf("BeginWebAuthnLogin: %v", f)
	}
	chB64, chID = beginChallenge(t, loginBegin)
	res, f := e.svc.FinishWebAuthnLogin(e.ctx, chID, auth.assertion(chB64, testOrigin, testHost), post())
	if f != nil || res.Session.AuthMethod != AuthMethodCookieWebAuthn {
		t.Fatalf("FinishWebAuthnLogin = %+v, %v", res, f)
	}
	// Sign counter was updated.
	stored, err := e.st.GetWebAuthnCredentialByCredentialID(e.ctx, auth.credID)
	if err != nil || stored.SignCount < 1 {
		t.Fatalf("stored sign count = %d err=%v", stored.SignCount, err)
	}

	// Reusing the consumed challenge fails.
	loginBegin, _ = e.svc.BeginWebAuthnLogin(e.ctx, testAdminNm, post())
	chB64, chID = beginChallenge(t, loginBegin)
	if _, f := e.svc.FinishWebAuthnLogin(e.ctx, chID, auth.assertion(chB64, testOrigin, testHost), post()); f != nil {
		t.Fatalf("valid login: %v", f)
	}
	if _, f := e.svc.FinishWebAuthnLogin(e.ctx, chID, auth.assertion(chB64, testOrigin, testHost), post()); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("reused challenge = %v, want CO_AUT204", f)
	}

	// An assertion without the UV flag is rejected (userVerification required).
	loginBegin, _ = e.svc.BeginWebAuthnLogin(e.ctx, testAdminNm, post())
	chB64, chID = beginChallenge(t, loginBegin)
	noUV := newSoftAuthenticator(t, []byte(testAdminID))
	noUV.credID = auth.credID
	noUV.key = auth.key
	noUV.flags = 0x01 // UP only, no UV
	if _, f := e.svc.FinishWebAuthnLogin(e.ctx, chID, noUV.assertion(chB64, testOrigin, testHost), post()); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("assertion without UV = %v, want CO_AUT204", f)
	}

	// An expired challenge is refused.
	loginBegin, _ = e.svc.BeginWebAuthnLogin(e.ctx, testAdminNm, post())
	chB64, chID = beginChallenge(t, loginBegin)
	e.clock.Advance(301 * time.Second)
	if _, f := e.svc.FinishWebAuthnLogin(e.ctx, chID, auth.assertion(chB64, testOrigin, testHost), post()); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("expired challenge = %v, want CO_AUT204", f)
	}

	// Unknown principal: begin still returns a challenge, finish fails as MFA_FAILED.
	ub, f := e.svc.BeginWebAuthnLogin(e.ctx, "nobody", post())
	if f != nil {
		t.Fatalf("begin for unknown principal: %v", f)
	}
	chB64, chID = beginChallenge(t, ub)
	if _, f := e.svc.FinishWebAuthnLogin(e.ctx, chID, auth.assertion(chB64, testOrigin, testHost), post()); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("unknown principal finish = %v, want CO_AUT204", f)
	}
}

func TestDeviceKeyDPoPLogin(t *testing.T) {
	e := newTestEnv(t, nil)
	sess := testAdminSession()
	key, spki, _, _ := testDeviceKey(t)
	view, f := e.svc.RegisterDeviceKey(e.ctx, sess, "phone", AlgDeviceDPoP, spki)
	if f != nil || view.Type != "device_key" {
		t.Fatalf("RegisterDeviceKey = %+v, %v", view, f)
	}
	htu := testOrigin + "/console/v0/auth/login"
	login := func(proof string) (*LoginResult, string, *Fault) {
		req := e.newRequest(http.MethodPost, "/console/v0/auth/login", "", "")
		return e.svc.LoginDeviceKeyDPoP(e.ctx, proof, req)
	}
	now := e.clock.Now().Unix()

	// No nonce -> 401 CO_AUT208 retryable, with a fresh DPoP-Nonce.
	jwk := jwkJSON(&key.PublicKey, false)
	res, nonce, f := login(signDPoP(t, key, jwk, "POST", htu, now, "jti-1", ""))
	if res != nil || f == nil || f.Err.Code != "CO_AUT208" || nonce == "" {
		t.Fatalf("missing nonce = res:%v f:%v nonce:%q, want CO_AUT208 + nonce", res, f, nonce)
	}

	// Valid proof with the server nonce succeeds.
	res, _, f = login(signDPoP(t, key, jwk, "POST", htu, now, "jti-1", nonce))
	if f != nil || res.Session.AuthMethod != AuthMethodDeviceKeyDPoP {
		t.Fatalf("DPoP login = %+v, %v", res, f)
	}

	// Reusing the consumed nonce -> CO_AUT208 with a new nonce.
	_, nonce2, f := login(signDPoP(t, key, jwk, "POST", htu, now, "jti-2", nonce))
	if f == nil || f.Err.Code != "CO_AUT208" || nonce2 == "" {
		t.Fatalf("reused nonce = %v nonce2=%q, want CO_AUT208", f, nonce2)
	}

	// jti replay with a fresh nonce -> CO_AUT206.
	nonce3 := e.svc.issueDPoPNonce(e.ctx)
	_, _, f = login(signDPoP(t, key, jwk, "POST", htu, now, "jti-1", nonce3))
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("jti replay = %v, want CO_AUT206", f)
	}

	// Bad signature -> CO_AUT206.
	nonce4 := e.svc.issueDPoPNonce(e.ctx)
	proof := signDPoP(t, key, jwk, "POST", htu, now, "jti-3", nonce4)
	tampered := proof[:len(proof)-4] + "AAAA"
	_, _, f = login(tampered)
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("bad signature = %v, want CO_AUT206", f)
	}

	// iat outside ±60s -> CO_AUT206.
	_, _, f = login(signDPoP(t, key, jwk, "POST", htu, now-120, "jti-4", nonce4))
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("stale iat = %v, want CO_AUT206", f)
	}
	// Wrong htm / htu -> CO_AUT206.
	_, _, f = login(signDPoP(t, key, jwk, "GET", htu, now, "jti-5", nonce4))
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("htm mismatch = %v, want CO_AUT206", f)
	}
	_, _, f = login(signDPoP(t, key, jwk, "POST", testOrigin+"/console/v0/auth/other", now, "jti-6", nonce4))
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("htu mismatch = %v, want CO_AUT206", f)
	}

	// Private JWK parameter d -> CO_AUT206.
	privJWK := jwkJSON(&key.PublicKey, true)
	_, _, f = login(signDPoP(t, key, privJWK, "POST", htu, now, "jti-7", nonce4))
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("private jwk = %v, want CO_AUT206", f)
	}

	// Ed25519 JWK (OKP) -> CO_AUT206 even before signature verification.
	edHeader := map[string]any{"typ": "dpop+jwt", "alg": "EdDSA", "jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
	edClaims := map[string]any{"jti": "jti-8", "htm": "POST", "htu": htu, "iat": now, "nonce": nonce4}
	hb, _ := json.Marshal(edHeader)
	cb, _ := json.Marshal(edClaims)
	edProof := base64RawURL(hb) + "." + base64RawURL(cb) + "." + base64RawURL(make([]byte, 64))
	_, _, f = login(edProof)
	if f == nil || f.Err.Code != "CO_AUT206" {
		t.Fatalf("Ed25519 JWK = %v, want CO_AUT206", f)
	}

	// Device key registration rejects Ed25519 public keys and unknown algs.
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edSPKI, _ := x509.MarshalPKIXPublicKey(edPub)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, sess, "ed", AlgDeviceDPoP, edSPKI); f == nil || f.Err.Code != "SV_REQ102" {
		t.Fatalf("Ed25519 device key = %v, want SV_REQ102", f)
	}
	if _, f := e.svc.RegisterDeviceKey(e.ctx, sess, "ed", "ed25519", spki); f == nil || f.Err.Code != "SV_REQ102" {
		t.Fatalf("ed25519 alg = %v, want SV_REQ102", f)
	}
}

func base64RawURL(b []byte) string {
	return base64RawURLStd.EncodeToString(b)
}

func TestDeviceKeyRFC9421Login(t *testing.T) {
	e := newTestEnv(t, nil)
	sess := testAdminSession()
	key, spki, keyID, _ := testDeviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, sess, "cli", AlgDeviceRFC9421, spki); f != nil {
		t.Fatalf("RegisterDeviceKey: %v", f)
	}
	body := []byte(`{}`)
	nonce16 := "0123456789abcdef"
	now := e.clock.Now().Unix()

	build := func(mutate func(r *http.Request, created int64) (string, int64), comps, sigOverride string) (*http.Request, []byte) {
		r := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/auth/login", strings.NewReader(string(body)))
		r.RemoteAddr = testClientIP
		r.Header.Set("User-Agent", testUA)
		r.Header.Set("Content-Type", "application/json")
		nonce, created := nonce16, now
		if mutate != nil {
			nonce, created = mutate(r, created)
		}
		signRFC9421(t, key, r, body, keyID, AlgDeviceRFC9421, RFC9421TagConsole, nonce, created, comps, sigOverride)
		return r, body
	}

	// Success.
	r, b := build(nil, "", "")
	res, f := e.svc.LoginDeviceKeyRFC9421(e.ctx, r, b)
	if f != nil || res.Session.AuthMethod != AuthMethodDeviceKeyRFC9421 {
		t.Fatalf("RFC9421 login = %+v, %v", res, f)
	}

	// Fresh env for the rejection table so lockout does not interfere.
	e2 := newTestEnv(t, nil)
	sess2 := testAdminSession()
	key2, spki2, keyID2, _ := testDeviceKey(t)
	if _, f := e2.svc.RegisterDeviceKey(e2.ctx, sess2, "cli", AlgDeviceRFC9421, spki2); f != nil {
		t.Fatalf("RegisterDeviceKey 2: %v", f)
	}
	now2 := e2.clock.Now().Unix()
	// Consume nonce16 once in e2 so the replay case below is meaningful.
	first := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/auth/login", strings.NewReader(string(body)))
	first.RemoteAddr = testClientIP
	first.Header.Set("User-Agent", testUA)
	signRFC9421(t, key2, first, body, keyID2, AlgDeviceRFC9421, RFC9421TagConsole, nonce16, now2, "", "")
	if _, f := e2.svc.LoginDeviceKeyRFC9421(e2.ctx, first, body); f != nil {
		t.Fatalf("e2 first RFC9421 login: %v", f)
	}
	mk := func(alg, tag, nonce, sigO, comps string, created int64, signedKey []byte) (*http.Request, []byte) {
		r := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/auth/login", strings.NewReader(string(body)))
		r.RemoteAddr = testClientIP
		r.Header.Set("User-Agent", testUA)
		signRFC9421(t, key2, r, body, keyID2, alg, tag, nonce, created, comps, sigO)
		return r, body
	}
	cases := []struct {
		name string
		req  *http.Request
		body []byte
	}{
		{"reused nonce", nil, nil},
		{"tag suzume-node", nil, nil},
		{"alg ed25519", nil, nil},
		{"DER signature", nil, nil},
		{"missing content-digest coverage", nil, nil},
		{"created outside ±60s", nil, nil},
		{"short nonce", nil, nil},
	}
	// Nonce replay: sign a fresh request with the already used nonce16.
	r, b = mk(AlgDeviceRFC9421, RFC9421TagConsole, nonce16, "", "", now2, nil)
	cases[0].req, cases[0].body = r, b
	r, b = mk(AlgDeviceRFC9421, RFC9421TagNode, "nonce-tag-node-16", "", "", now2, nil)
	cases[1].req, cases[1].body = r, b
	r, b = mk("ed25519", RFC9421TagConsole, "nonce-ed25519-16", "", "", now2, nil)
	cases[2].req, cases[2].body = r, b
	r, b = mk(AlgDeviceRFC9421, RFC9421TagConsole, "nonce-der-16bytes", "der", "", now2, nil)
	cases[3].req, cases[3].body = r, b
	r, b = mk(AlgDeviceRFC9421, RFC9421TagConsole, "nonce-nocontent-16", "", `"@method" "@authority" "@path"`, now2, nil)
	cases[4].req, cases[4].body = r, b
	r, b = mk(AlgDeviceRFC9421, RFC9421TagConsole, "nonce-created-16xx", "", "", now2-120, nil)
	cases[5].req, cases[5].body = r, b
	r, b = mk(AlgDeviceRFC9421, RFC9421TagConsole, "short", "", "", now2, nil)
	cases[6].req, cases[6].body = r, b
	for _, tc := range cases {
		if _, f := e2.svc.LoginDeviceKeyRFC9421(e2.ctx, tc.req, tc.body); f == nil || f.Err.Code != "CO_AUT207" {
			t.Errorf("%s = %v, want CO_AUT207", tc.name, f)
		}
	}

	// A query parameter present but not covered is refused.
	qReq := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/auth/login?x=1", strings.NewReader(string(body)))
	qReq.RemoteAddr = testClientIP
	qReq.Header.Set("User-Agent", testUA)
	signRFC9421(t, key2, qReq, body, keyID2, AlgDeviceRFC9421, RFC9421TagConsole, "nonce-noquery-16xx", now2, `"@method" "@authority" "@path" "content-digest"`, "")
	if _, f := e2.svc.LoginDeviceKeyRFC9421(e2.ctx, qReq, body); f == nil || f.Err.Code != "CO_AUT207" {
		t.Errorf("query not covered = %v, want CO_AUT207", f)
	}

	// Content-Digest mismatch: sign then change the body.
	mm, _ := mk(AlgDeviceRFC9421, RFC9421TagConsole, "nonce-digest-16xx", "", "", now2, nil)
	if _, f := e2.svc.LoginDeviceKeyRFC9421(e2.ctx, mm, []byte(`{"method":"totp"}`)); f == nil || f.Err.Code != "CO_AUT207" {
		t.Errorf("content-digest mismatch = %v, want CO_AUT207", f)
	}

	// A stored Ed25519 public key row (alg column says ecdsa-p256-sha256) is refused.
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edSPKI, _ := x509.MarshalPKIXPublicKey(edPub)
	edKeyID := "sha256:" + strings.Repeat("ab", 32)
	if err := e2.st.CreateDeviceKey(e2.ctx, store.DeviceKey{
		ID: "dk_ed25519", AdminPrincipalID: testAdminID, KeyID: edKeyID, JKT: "jkt-ed",
		Alg: AlgDeviceRFC9421, PublicKey: edSPKI, Status: "active", CreatedAt: now2,
	}); err != nil {
		t.Fatalf("seed Ed25519 device key: %v", err)
	}
	edReq := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/auth/login", strings.NewReader(string(body)))
	edReq.RemoteAddr = testClientIP
	edReq.Header.Set("User-Agent", testUA)
	signRFC9421(t, key2, edReq, body, edKeyID, AlgDeviceRFC9421, RFC9421TagConsole, "nonce-edkey-16xxxx", now2, "", "")
	if _, f := e2.svc.LoginDeviceKeyRFC9421(e2.ctx, edReq, body); f == nil || f.Err.Code != "CO_AUT207" {
		t.Errorf("Ed25519 stored key = %v, want CO_AUT207", f)
	}
}

func TestSessionCSRFAndBinding(t *testing.T) {
	e := newTestEnv(t, nil)
	secret, _ := GenerateTOTPSecret()
	e.addTOTP(testAdminID, secret)
	res := e.loginTOTP(secret, "/console/v0/auth/login")
	sess := e.sessionInfo(res)

	// Authenticate with the cookie succeeds and refreshes idle.
	req := e.requestWithSession(http.MethodGet, "/console/v0/auth/me", res, "")
	got, f := e.svc.Authenticate(e.ctx, req)
	if f != nil || got.PrincipalID != testAdminID {
		t.Fatalf("Authenticate = %+v, %v", got, f)
	}
	// Unsafe request with valid CSRF + Origin + Sec-Fetch-Site passes.
	up := e.requestWithSession(http.MethodPost, "/console/v0/auth/logout", res, "{}")
	if f := e.svc.ValidateUnsafeRequest(sess, up); f != nil {
		t.Fatalf("valid unsafe request: %v", f)
	}

	mutations := []struct {
		name string
		edit func(r *http.Request)
	}{
		{"missing CSRF", func(r *http.Request) { r.Header.Del(CSRFHeaderName) }},
		{"wrong CSRF", func(r *http.Request) { r.Header.Set(CSRFHeaderName, "not-the-token") }},
		{"missing Origin", func(r *http.Request) { r.Header.Del("Origin") }},
		{"Origin mismatch", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }},
		{"missing Sec-Fetch-Site", func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }},
		{"Sec-Fetch-Site cross-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
	}
	for _, m := range mutations {
		r := e.requestWithSession(http.MethodPost, "/console/v0/auth/logout", res, "{}")
		m.edit(r)
		if f := e.svc.ValidateUnsafeRequest(sess, r); f == nil || f.Err.Code != "CO_AUT203" {
			t.Errorf("%s = %v, want CO_AUT203", m.name, f)
		}
	}

	// console.allowed_origins is consulted only for a different Origin, and
	// Sec-Fetch-Site: cross-site is still refused.
	e2 := newTestEnv(t, func(c *config.Config) {
		c.Console.AllowedOrigins = []string{"https://console.example.test"}
	})
	secret2, _ := GenerateTOTPSecret()
	e2.addTOTP(testAdminID, secret2)
	res2 := e2.loginTOTP(secret2, "/console/v0/auth/login")
	sess2 := e2.sessionInfo(res2)
	allowed := e2.requestWithSession(http.MethodPost, "/console/v0/auth/logout", res2, "{}")
	allowed.Header.Set("Origin", "https://console.example.test")
	allowed.Header.Set("Sec-Fetch-Site", "same-site")
	if f := e2.svc.ValidateUnsafeRequest(sess2, allowed); f != nil {
		t.Fatalf("allowed origin rejected: %v", f)
	}
	allowedCross := e2.requestWithSession(http.MethodPost, "/console/v0/auth/logout", res2, "{}")
	allowedCross.Header.Set("Origin", "https://console.example.test")
	allowedCross.Header.Set("Sec-Fetch-Site", "cross-site")
	if f := e2.svc.ValidateUnsafeRequest(sess2, allowedCross); f == nil || f.Err.Code != "CO_AUT203" {
		t.Fatalf("allowed origin cross-site = %v, want CO_AUT203", f)
	}

	// UA change -> 401 CO_AUT205 and the session is revoked.
	otherUA := e.requestWithSession(http.MethodGet, "/console/v0/auth/me", res, "")
	otherUA.Header.Set("User-Agent", "AnotherBrowser/9.9")
	if _, f := e.svc.Authenticate(e.ctx, otherUA); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("UA change = %v, want CO_AUT205", f)
	}
	if _, f := e.svc.Authenticate(e.ctx, e.requestWithSession(http.MethodGet, "/console/v0/auth/me", res, "")); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("revoked session after UA change = %v, want CO_AUT205", f)
	}

	// IP change -> 401 CO_AUT205.
	e.clock.Advance(30 * time.Second)
	res3 := e.loginTOTP(secret, "/console/v0/auth/login")
	otherIP := e.requestWithSession(http.MethodGet, "/console/v0/auth/me", res3, "")
	otherIP.RemoteAddr = "198.51.100.7:9999"
	if _, f := e.svc.Authenticate(e.ctx, otherIP); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("IP change = %v, want CO_AUT205", f)
	}

	// Missing / unknown cookie -> 401 CO_AUT205.
	bare := e.newRequest(http.MethodGet, "/console/v0/auth/me", "", "")
	if _, f := e.svc.Authenticate(e.ctx, bare); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("missing cookie = %v, want CO_AUT205", f)
	}

	// Idle 12h expiry.
	e.clock.Advance(30 * time.Second)
	res4 := e.loginTOTP(secret, "/console/v0/auth/login")
	e.clock.Advance(12*time.Hour + time.Second)
	if _, f := e.svc.Authenticate(e.ctx, e.requestWithSession(http.MethodGet, "/console/v0/auth/me", res4, "")); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("idle expiry = %v, want CO_AUT205", f)
	}

	// Maximum 24h lifetime holds even with regular activity.
	e2.clock.Advance(30 * time.Second)
	res5 := e2.loginTOTP(secret2, "/console/v0/auth/login")
	for i := 0; i < 2; i++ {
		e2.clock.Advance(8 * time.Hour)
		if _, f := e2.svc.Authenticate(e2.ctx, e2.requestWithSession(http.MethodGet, "/console/v0/auth/me", res5, "")); f != nil {
			t.Fatalf("activity within max lifetime: %v", f)
		}
	}
	e2.clock.Advance(8*time.Hour + time.Second)
	if _, f := e2.svc.Authenticate(e2.ctx, e2.requestWithSession(http.MethodGet, "/console/v0/auth/me", res5, "")); f == nil || f.Err.Code != "CO_AUT205" {
		t.Fatalf("max lifetime expiry = %v, want CO_AUT205", f)
	}
}

func TestReauthSingleUseAndReusable(t *testing.T) {
	e := newTestEnv(t, nil)
	secret, _ := GenerateTOTPSecret()
	e.addTOTP(testAdminID, secret)
	res := e.loginTOTP(secret, "/console/v0/auth/login")
	sess := e.sessionInfo(res)
	proof := func() *MFAProof {
		e.clock.Advance(30 * time.Second)
		return &MFAProof{Method: "totp", Code: TOTPCodeAt(secret, e.clock.Now())}
	}
	issue := func(scope, target string, p *MFAProof) (*ReauthResult, *Fault) {
		return e.svc.IssueReauth(e.ctx, sess, ReauthRequest{ActionScope: scope, TargetID: target, MFAProof: p}, e.newRequest(http.MethodPost, "/console/v0/auth/reauth", "", ""))
	}

	// Validation errors.
	if _, f := issue("bogus.scope", "x", proof()); f == nil || f.Err.Code != "SV_REQ102" {
		t.Fatalf("unknown scope = %v, want SV_REQ102", f)
	}
	if _, f := issue(ScopeOAuthDecide, "", proof()); f == nil || f.Err.Code != "SV_REQ102" {
		t.Fatalf("single-use without target_id = %v, want SV_REQ102", f)
	}
	if _, f := issue(ScopeOAuthDecide, "req_1", nil); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("missing mfa_proof = %v, want CO_AUT204", f)
	}
	if _, f := issue(ScopeOAuthDecide, "req_1", &MFAProof{Method: "totp", Code: "000000"}); f == nil || f.Err.Code != "CO_AUT204" {
		t.Fatalf("wrong mfa code = %v, want CO_AUT204", f)
	}

	// Single-use token bound to target_id.
	r1, f := issue(ScopeOAuthDecide, "req_1", proof())
	if f != nil || r1.Mode != ReauthModeSingleUse || r1.ReauthToken == "" || r1.TTLSec != 300 {
		t.Fatalf("issue single-use = %+v, %v", r1, f)
	}
	// Stored only as a hash.
	if _, err := e.st.GetReauthTokenByHash(e.ctx, sha256Hex(r1.ReauthToken)); err != nil {
		t.Fatalf("reauth token hash not stored: %v", err)
	}
	if _, err := e.st.GetReauthTokenByHash(e.ctx, r1.ReauthToken); err == nil {
		t.Fatalf("raw reauth token must not be stored")
	}
	if f := e.svc.CheckReauth(e.ctx, sess, r1.ReauthToken, ScopeOAuthDecide, "other_target"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("wrong target_id = %v, want CO_AUT202", f)
	}
	if f := e.svc.CheckReauth(e.ctx, sess, r1.ReauthToken, ScopeOAuthDecide, "req_1"); f != nil {
		t.Fatalf("first single-use check: %v", f)
	}
	if f := e.svc.CheckReauth(e.ctx, sess, r1.ReauthToken, ScopeOAuthDecide, "req_1"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("second single-use check = %v, want CO_AUT202", f)
	}
	// Second token: different target_id and different scope refused.
	r2, f := issue(ScopeOAuthDecide, "req_2", proof())
	if f != nil {
		t.Fatalf("issue r2: %v", f)
	}
	if f := e.svc.CheckReauth(e.ctx, sess, r2.ReauthToken, ScopeOAuthDecide, "req_1"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("different target = %v, want CO_AUT202", f)
	}
	if f := e.svc.CheckReauth(e.ctx, sess, r2.ReauthToken, ScopeKeysManage, "req_2"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("different scope = %v, want CO_AUT202", f)
	}
	if f := e.svc.CheckReauth(e.ctx, sess, "", ScopeOAuthDecide, "req_2"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("missing token = %v, want CO_AUT202", f)
	}
	// Token bound to the issuing session.
	otherSess := *sess
	otherSess.ID = "cs_other"
	if f := e.svc.CheckReauth(e.ctx, &otherSess, r2.ReauthToken, ScopeOAuthDecide, "req_2"); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("other session = %v, want CO_AUT202", f)
	}

	// Reusable scope: multiple uses inside 300s, wrong scope refused, expiry refused.
	r3, f := issue(ScopeGrantsWrite, "", proof())
	if f != nil || r3.Mode != ReauthModeScopeReusable {
		t.Fatalf("issue reusable = %+v, %v", r3, f)
	}
	for i := 0; i < 2; i++ {
		if f := e.svc.CheckReauth(e.ctx, sess, r3.ReauthToken, ScopeGrantsWrite, ""); f != nil {
			t.Fatalf("reusable check %d: %v", i+1, f)
		}
	}
	if f := e.svc.CheckReauth(e.ctx, sess, r3.ReauthToken, ScopeSettingsWrite, ""); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("reusable wrong scope = %v, want CO_AUT202", f)
	}
	e.clock.Advance(301 * time.Second)
	if f := e.svc.CheckReauth(e.ctx, sess, r3.ReauthToken, ScopeGrantsWrite, ""); f == nil || f.Err.Code != "CO_AUT202" {
		t.Fatalf("expired reusable = %v, want CO_AUT202", f)
	}

	// RequireReauth middleware: single-use consumed once, then 403 CO_AUT202.
	e.clock.Advance(30 * time.Second)
	r4, f := issue(ScopeStopsRelease, "stop_9", &MFAProof{Method: "totp", Code: TOTPCodeAt(secret, e.clock.Now())})
	if f != nil {
		t.Fatalf("issue r4: %v", f)
	}
	calls := 0
	protected := e.svc.RequireReauth(ScopeStopsRelease, "stop_9")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	do := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/protected", nil)
		req = req.WithContext(WithSession(req.Context(), sess))
		if token != "" {
			req.Header.Set(ReauthHeaderName, token)
		}
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(r4.ReauthToken); rec.Code != http.StatusOK || calls != 1 {
		t.Fatalf("RequireReauth first call = %d calls=%d", rec.Code, calls)
	}
	rec := do(r4.ReauthToken)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CO_AUT202") {
		t.Fatalf("RequireReauth second call = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	if rec := do(""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CO_AUT202") {
		t.Fatalf("RequireReauth without token = %d %s", rec.Code, rec.Body.String())
	}
	// Without an attached session the middleware answers 401 CO_AUT205.
	req := httptest.NewRequest(http.MethodPost, testOrigin+"/console/v0/protected", nil)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "CO_AUT205") {
		t.Fatalf("RequireReauth without session = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}
}

func TestLastCredentialProtection(t *testing.T) {
	e := newTestEnv(t, nil)
	sess := testAdminSession()
	secret1, _ := GenerateTOTPSecret()
	totp1 := e.addTOTP(testAdminID, secret1)

	// Only credential -> disable and delete are refused with CO_RES402.
	if f := e.svc.DisableCredential(e.ctx, sess, totp1); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("disable last credential = %v, want CO_RES402", f)
	}
	if f := e.svc.DeleteCredential(e.ctx, sess, totp1); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("delete last credential = %v, want CO_RES402", f)
	}

	// Adding a device key allows deleting the device key, but the last MFA
	// factor (TOTP) remains protected.
	key, spki, _, _ := testDeviceKey(t)
	dk, f := e.svc.RegisterDeviceKey(e.ctx, sess, "laptop", AlgDeviceDPoP, spki)
	if f != nil {
		t.Fatalf("RegisterDeviceKey: %v", f)
	}
	_ = key
	if f := e.svc.DeleteCredential(e.ctx, sess, totp1); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("delete last MFA factor with device key present = %v, want CO_RES402", f)
	}
	if f := e.svc.DeleteCredential(e.ctx, sess, dk.ID); f != nil {
		t.Fatalf("delete device key while TOTP remains: %v", f)
	}
	// Now TOTP is the only remaining credential again.
	if f := e.svc.DisableCredential(e.ctx, sess, totp1); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("disable last remaining credential = %v, want CO_RES402", f)
	}

	// Two MFA factors: disabling one is allowed, the last stays protected.
	secret2, _ := GenerateTOTPSecret()
	totp2 := e.addTOTP(testAdminID, secret2)
	if f := e.svc.DisableCredential(e.ctx, sess, totp1); f != nil {
		t.Fatalf("disable one of two MFA factors: %v", f)
	}
	if f := e.svc.DisableCredential(e.ctx, sess, totp2); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("disable last active MFA factor = %v, want CO_RES402", f)
	}
	if f := e.svc.DeleteCredential(e.ctx, sess, totp2); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("delete last active MFA factor = %v, want CO_RES402", f)
	}
	// Disabled credential can be deleted (it is not active) and unknown ids 404.
	if f := e.svc.DeleteCredential(e.ctx, sess, totp1); f != nil {
		t.Fatalf("delete disabled credential: %v", f)
	}
	if f := e.svc.DeleteCredential(e.ctx, sess, "totp_missing"); f == nil || f.Err.Code != "CO_RES301" {
		t.Fatalf("delete unknown credential = %v, want CO_RES301", f)
	}

	// A principal whose only credential is a device key is protected too.
	otherID, _ := e.svc.ids.New(platform.PrefixOwner)
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(e.ctx, store.Principal{
		ID: otherID, Kind: "owner", Name: "admin2", Status: "active",
		IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal admin2: %v", err)
	}
	sess2 := &SessionInfo{ID: "cs_x2", PrincipalID: otherID}
	_, spki2, _, _ := testDeviceKey(t)
	dk2, f := e.svc.RegisterDeviceKey(e.ctx, sess2, "solo", AlgDeviceRFC9421, spki2)
	if f != nil {
		t.Fatalf("RegisterDeviceKey 2: %v", f)
	}
	if f := e.svc.DeleteCredential(e.ctx, sess2, dk2.ID); f == nil || f.Err.Code != "CO_RES402" {
		t.Fatalf("delete last device key = %v, want CO_RES402", f)
	}
}
