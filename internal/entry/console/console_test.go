package consoleentry

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

const (
	testOrigin  = "https://mcp.example.test"
	testHost    = "mcp.example.test"
	testAdminID = "owner_01JQZ0000000000000000000A"
	testAdminNm = "admin"
	testUA      = "ConsoleTestBrowser/1.0"
)

type consoleEnv struct {
	t       *testing.T
	ctx     context.Context
	clock   *platform.FakeClock
	cfg     *config.Config
	st      *store.Store
	kek     *crypto.KEK
	svc     *consoleauth.Service
	oauth   *oauth.Service
	prSvc   *principals.Service
	auditor *audit.Recorder
	router  *httpapi.Router
}

func newEnv(t *testing.T, mutate func(*config.Config)) *consoleEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1767225600, 0))
	cfg := config.Default()
	cfg.PublicURL = testOrigin
	if mutate != nil {
		mutate(cfg)
	}
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	now := clock.Now().Unix()
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: testAdminID, Kind: "owner", Name: testAdminNm, Status: "active",
		IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	keyPath := t.TempDir() + "/master.key"
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: keyPath, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	salt := bytes.Repeat([]byte{0x5a}, 32)
	svc, err := consoleauth.NewService(consoleauth.Options{
		Store: st, Config: cfg, Clock: clock, KEK: kek, IPHashSalt: salt,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("consoleauth.NewService: %v", err)
	}
	oauthSvc, err := oauth.NewService(oauth.Options{
		Store: st, Config: cfg, Clock: clock,
		Secrets: oauth.Secrets{CodeHMAC: bytes.Repeat([]byte{0x33}, 32)},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("oauth.NewService: %v", err)
	}
	prSvc := principals.NewService(st, clock)
	auditor := audit.NewRecorder(clock)
	router := httpapi.NewRouter(httpapi.Options{Config: cfg, Clock: clock})
	if err := Register(router, Options{Config: cfg, Clock: clock, Service: svc, OAuth: oauthSvc, Principals: prSvc, Auditor: auditor}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return &consoleEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, kek: kek, svc: svc, oauth: oauthSvc, prSvc: prSvc, auditor: auditor, router: router}
}

type header map[string]string

func (e *consoleEnv) do(method, path, body string, hdr header, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.doUA(method, path, body, hdr, testUA, cookies...)
}

func (e *consoleEnv) doUA(method, path, body string, hdr header, ua string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, testOrigin+path, rdr)
	req.RemoteAddr = "192.0.2.10:4321"
	req.Header.Set("User-Agent", ua)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		if k == "Content-Type" {
			req.Header.Set(k, v)
			continue
		}
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body is not JSON (%d): %s", rec.Code, rec.Body.String())
	}
	return m
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	m := decodeBody(t, rec)
	code, _ := m["code"].(string)
	return code
}

func sessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == consoleauth.SessionCookieName {
			return c
		}
	}
	return nil
}

// seedTOTP stores an active TOTP credential with secret and returns its id.
func (e *consoleEnv) seedTOTP(id string, secret []byte) {
	e.t.Helper()
	enc, err := crypto.Seal(e.kek, "totp_credentials|"+id, secret)
	if err != nil {
		e.t.Fatalf("Seal: %v", err)
	}
	if err := e.st.CreateTotpCredential(e.ctx, store.TotpCredential{
		ID: id, AdminPrincipalID: testAdminID, SecretEnc: enc, Status: "active",
		CreatedAt: e.clock.Now().Unix(),
	}); err != nil {
		e.t.Fatalf("CreateTotpCredential: %v", err)
	}
}

func totpAt(secret []byte, t time.Time) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(t.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | (uint32(sum[off+1])&0xff)<<16 | (uint32(sum[off+2])&0xff)<<8 | uint32(sum[off+3])&0xff
	return fmt.Sprintf("%06d", bin%1_000_000)
}

func randomSecret(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

type loginState struct {
	cookie *http.Cookie
	csrf   string
	body   map[string]any
}

func (e *consoleEnv) loginWithTOTP(secret []byte) *loginState {
	e.t.Helper()
	code := totpAt(secret, e.clock.Now())
	rec := e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"totp","principal":%q,"code":%q}`, testAdminNm, code), nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("TOTP login = %d %s", rec.Code, rec.Body.String())
	}
	ck := sessionCookie(rec)
	if ck == nil {
		e.t.Fatalf("no session cookie in login response")
	}
	return &loginState{cookie: ck, csrf: decodeBody(e.t, rec)["csrf_token"].(string), body: decodeBody(e.t, rec)}
}

func (s *loginState) secureHeaders() header {
	return header{
		consoleauth.CSRFHeaderName: s.csrf,
		"Origin":                   testOrigin,
		"Sec-Fetch-Site":           "same-origin",
	}
}

func TestNoPasswordAuthenticationAPI(t *testing.T) {
	e := newEnv(t, nil)
	for _, p := range e.router.Routes() {
		// /console/v0/dav/... manages read-only WebDAV app passwords (PR-15),
		// not Console password login: the Console itself has no password
		// authentication API, which is what this guard protects.
		if strings.HasPrefix(p, "/console/v0/dav/") {
			continue
		}
		if strings.Contains(strings.ToLower(p), "password") {
			t.Errorf("registered route %q mentions password", p)
		}
	}
	cases := []struct {
		method, path string
	}{
		{http.MethodPost, "/console/v0/auth/password"},
		{http.MethodPost, "/console/v0/auth/password/set"},
		{http.MethodPut, "/console/v0/auth/password"},
		{http.MethodGet, "/console/v0/auth/password"},
		{http.MethodPost, "/console/v0/auth/login/password"},
		{http.MethodPost, "/console/v0/password"},
	}
	for _, tc := range cases {
		rec := e.do(tc.method, tc.path, `{"password":"hunter2"}`, nil)
		if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
			t.Errorf("%s %s = %d %s, want 404 SV_REQ301", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// A password login attempt is not an authentication method.
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	rec := e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"password","principal":%q,"password":"hunter2"}`, testAdminNm), nil)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("password login = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	if sessionCookie(rec) != nil {
		t.Fatalf("password login must not set a session cookie")
	}
	// An empty JSON login is a bad request, not a password prompt.
	rec = e.do(http.MethodPost, PathLogin, ``, nil)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ101" {
		t.Fatalf("empty login body = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	// Wrong content type is 415.
	rec = e.do(http.MethodPost, PathLogin, `{"method":"totp"}`, header{"Content-Type": "text/plain"})
	if rec.Code != http.StatusUnsupportedMediaType || errorCode(t, rec) != "SV_REQ103" {
		t.Fatalf("wrong content type = %d %s, want 415 SV_REQ103", rec.Code, rec.Body.String())
	}
	// Malformed JSON is 400 SV_REQ101.
	rec = e.do(http.MethodPost, PathLogin, `{not json`, nil)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ101" {
		t.Fatalf("malformed JSON = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
}

func TestTOTPHTTPLoginSessionMeLogoutAndCSRF(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)

	// Wrong code is 401 CO_AUT204 and sets no cookie.
	rec := e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"totp","principal":%q,"code":"000000"}`, testAdminNm), nil)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT204" {
		t.Fatalf("wrong TOTP = %d %s, want 401 CO_AUT204", rec.Code, rec.Body.String())
	}
	if sessionCookie(rec) != nil {
		t.Fatalf("failed login set a cookie")
	}

	ls := e.loginWithTOTP(secret)
	ck := ls.cookie
	if ck.Name != "__Host-suzume_session" || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("cookie attributes = %+v", ck)
	}
	if ls.csrf == "" || ls.body["preferred"] != "webauthn" {
		t.Fatalf("login body = %v", ls.body)
	}
	sess := ls.body["session"].(map[string]any)
	if sess["auth_method"] != "cookie_totp" {
		t.Fatalf("auth_method = %v", sess["auth_method"])
	}
	created := int64(sess["created_at"].(float64))
	if idle := int64(sess["idle_expires_at"].(float64)); idle-created != 43200 {
		t.Fatalf("idle TTL = %d, want 43200", idle-created)
	}
	if mx := int64(sess["max_expires_at"].(float64)); mx-created != 86400 {
		t.Fatalf("max TTL = %d, want 86400", mx-created)
	}
	// The response never echoes the raw session token or CSRF hash.
	if strings.Contains(rec.Body.String(), ck.Value) {
		t.Fatalf("login body leaks the raw session cookie value")
	}

	// /auth/me with the cookie.
	rec = e.do(http.MethodGet, PathMe, "", nil, ck)
	if rec.Code != http.StatusOK {
		t.Fatalf("me = %d %s", rec.Code, rec.Body.String())
	}
	me := decodeBody(t, rec)
	princ := me["principal"].(map[string]any)
	if princ["id"] != testAdminID || princ["name"] != testAdminNm || princ["is_console_admin"] != true {
		t.Fatalf("me principal = %v", princ)
	}
	if strings.Contains(rec.Body.String(), base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)) {
		t.Fatalf("me leaks the TOTP secret")
	}
	// Without cookie -> 401 CO_AUT205.
	rec = e.do(http.MethodGet, PathMe, "", nil)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("me without cookie = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}

	// UA change requires re-authentication (401 CO_AUT205).
	rec = e.doUA(http.MethodGet, PathMe, "", nil, "OtherBrowser/2.0", ck)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("me after UA change = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}
	// Session was revoked: the original UA now fails too.
	rec = e.do(http.MethodGet, PathMe, "", nil, ck)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("me after revocation = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}

	// Fresh login for CSRF/Origin/Sec-Fetch-Site checks (clock advanced one step).
	e.clock.Advance(30 * time.Second)
	ls = e.loginWithTOTP(secret)

	mutate := []struct {
		name string
		edit func(h header)
	}{
		{"missing CSRF", func(h header) { delete(h, consoleauth.CSRFHeaderName) }},
		{"wrong CSRF", func(h header) { h[consoleauth.CSRFHeaderName] = "wrong" }},
		{"missing Origin", func(h header) { delete(h, "Origin") }},
		{"Origin mismatch", func(h header) { h["Origin"] = "https://evil.example" }},
		{"missing Sec-Fetch-Site", func(h header) { delete(h, "Sec-Fetch-Site") }},
		{"cross-site", func(h header) { h["Sec-Fetch-Site"] = "cross-site" }},
	}
	for _, m := range mutate {
		h := ls.secureHeaders()
		m.edit(h)
		rec := e.do(http.MethodPost, PathLogout, `{}`, h, ls.cookie)
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT203" {
			t.Errorf("%s = %d %s, want 403 CO_AUT203", m.name, rec.Code, rec.Body.String())
		}
	}

	// Valid logout revokes the session and clears the cookie.
	rec = e.do(http.MethodPost, PathLogout, `{}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d %s", rec.Code, rec.Body.String())
	}
	cleared := sessionCookie(rec)
	if cleared == nil || cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("logout must clear the session cookie: %+v", cleared)
	}
	rec = e.do(http.MethodGet, PathMe, "", nil, ls.cookie)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("me after logout = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------- WebAuthn test authenticator

func cborHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n <= 0xff:
		return []byte{m | 24, byte(n)}
	case n <= 0xffff:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	case n <= 0xffffffff:
		return []byte{m | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		return append([]byte{m | 27}, b[:]...)
	}
}
func cborUint(n uint64) []byte { return cborHead(0, n) }
func cborNeg(n int64) []byte   { return cborHead(1, uint64(-1-n)) }
func cborBytes(b []byte) []byte {
	return append(cborHead(2, uint64(len(b))), b...)
}
func cborText(s string) []byte { return append(cborHead(3, uint64(len(s))), s...) }
func cborMap(pairs ...[]byte) []byte {
	out := cborHead(5, uint64(len(pairs)/2))
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

type softAuth struct {
	credID []byte
	key    *ecdsa.PrivateKey
	userID []byte
	count  uint32
}

func newSoftAuth(t *testing.T) *softAuth {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return &softAuth{credID: id, key: key, userID: []byte(testAdminID)}
}

func (a *softAuth) cose() []byte {
	return cborMap(
		cborUint(1), cborUint(2), cborUint(3), cborNeg(-7),
		cborNeg(-1), cborUint(1),
		cborNeg(-2), cborBytes(pad32(a.key.PublicKey.X.Bytes())),
		cborNeg(-3), cborBytes(pad32(a.key.PublicKey.Y.Bytes())),
	)
}

func (a *softAuth) registration(challengeB64 string) string {
	clientData := `{"type":"webauthn.create","challenge":"` + challengeB64 + `","origin":"` + testOrigin + `","crossOrigin":false}`
	rpHash := sha256.Sum256([]byte(testHost))
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x45, 0, 0, 0, 0)
	authData = append(authData, make([]byte, 16)...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, a.credID...)
	authData = append(authData, a.cose()...)
	att := cborMap(cborText("fmt"), cborText("none"), cborText("attStmt"), cborMap(), cborText("authData"), cborBytes(authData))
	resp := map[string]any{
		"id": base64.RawURLEncoding.EncodeToString(a.credID), "rawId": base64.RawURLEncoding.EncodeToString(a.credID),
		"type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(clientData)),
			"attestationObject": base64.RawURLEncoding.EncodeToString(att),
			"transports":        []string{"internal"},
		},
		"authenticatorAttachment": "platform",
	}
	out, _ := json.Marshal(resp)
	return string(out)
}

func (a *softAuth) assertion(challengeB64 string) string {
	clientData := `{"type":"webauthn.get","challenge":"` + challengeB64 + `","origin":"` + testOrigin + `","crossOrigin":false}`
	rpHash := sha256.Sum256([]byte(testHost))
	a.count++
	authData := append([]byte{}, rpHash[:]...)
	authData = append(authData, 0x05, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(authData[33:37], a.count)
	clientHash := sha256.Sum256([]byte(clientData))
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t := err
		panic(t)
	}
	resp := map[string]any{
		"id": base64.RawURLEncoding.EncodeToString(a.credID), "rawId": base64.RawURLEncoding.EncodeToString(a.credID),
		"type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(clientData)),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(a.userID),
		},
	}
	out, _ := json.Marshal(resp)
	return string(out)
}

func TestEnrollmentAndWebAuthnHTTPFlow(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	// TOTP enrollment over HTTP. Each enrollment request carries its own
	// single-use keys.manage reauth token bound to target_id "new".
	tok := e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec := e.do(http.MethodPost, PathTOTPEnrollBegin, `{}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp enroll begin = %d %s", rec.Code, rec.Body.String())
	}
	var enroll struct {
		ChallengeID string `json:"challenge_id"`
		Secret      string `json:"secret"`
		OtpauthURI  string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &enroll); err != nil || enroll.Secret == "" || enroll.ChallengeID == "" {
		t.Fatalf("totp enroll body = %s", rec.Body.String())
	}
	newSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.Secret)
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathTOTPEnrollFinish, fmt.Sprintf(`{"challenge_id":%q,"code":%q}`, enroll.ChallengeID, totpAt(newSecret, e.clock.Now())), withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp enroll finish = %d %s", rec.Code, rec.Body.String())
	}

	// WebAuthn registration over HTTP.
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathWebAuthnRegBegin, `{"name":"my passkey"}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("webauthn reg begin = %d %s", rec.Code, rec.Body.String())
	}
	var regBegin struct {
		ChallengeID string `json:"challenge_id"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &regBegin); err != nil || regBegin.ChallengeID == "" {
		t.Fatalf("webauthn reg begin body = %s", rec.Body.String())
	}
	auth := newSoftAuth(t)
	regBody := fmt.Sprintf(`{"challenge_id":%q,"credential":%s,"name":"my passkey"}`, regBegin.ChallengeID, auth.registration(regBegin.PublicKey.Challenge))
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathWebAuthnRegFinish, regBody, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"type":"webauthn"`) {
		t.Fatalf("webauthn reg finish = %d %s", rec.Code, rec.Body.String())
	}

	// Logout, then login via WebAuthn (begin then finish).
	rec = e.do(http.MethodPost, PathLogout, `{}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"webauthn","principal":%q}`, testAdminNm), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("webauthn login begin = %d %s", rec.Code, rec.Body.String())
	}
	m := decodeBody(t, rec)
	chID := m["challenge_id"].(string)
	pk := m["publicKey"].(map[string]any)
	if pk["userVerification"] != "required" || m["preferred"] != "webauthn" {
		t.Fatalf("webauthn login begin options = %v", m)
	}
	challengeB64 := pk["challenge"].(string)

	// A wrong credential fails with 401 CO_AUT204.
	other := newSoftAuth(t)
	bad := fmt.Sprintf(`{"method":"webauthn","challenge_id":%q,"credential":%s}`, chID, other.assertion(challengeB64))
	rec = e.do(http.MethodPost, PathLogin, bad, nil)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT204" {
		t.Fatalf("wrong credential = %d %s, want 401 CO_AUT204", rec.Code, rec.Body.String())
	}

	// Fresh challenge: valid assertion logs in.
	rec = e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"webauthn","principal":%q}`, testAdminNm), nil)
	m = decodeBody(t, rec)
	chID = m["challenge_id"].(string)
	challengeB64 = m["publicKey"].(map[string]any)["challenge"].(string)
	good := fmt.Sprintf(`{"method":"webauthn","challenge_id":%q,"credential":%s}`, chID, auth.assertion(challengeB64))
	rec = e.do(http.MethodPost, PathLogin, good, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("webauthn login finish = %d %s", rec.Code, rec.Body.String())
	}
	if ck := sessionCookie(rec); ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("webauthn login cookie = %+v", ck)
	}
	if decodeBody(t, rec)["session"].(map[string]any)["auth_method"] != "cookie_webauthn" {
		t.Fatalf("webauthn auth_method = %s", rec.Body.String())
	}
}

// ---------------------------------------------------------------- device keys over HTTP

func deviceKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return key, spki
}

func signDPoP(t *testing.T, key *ecdsa.PrivateKey, htm, htu string, iat int64, jti, nonce string) string {
	t.Helper()
	x := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.X.Bytes()))
	y := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.Y.Bytes()))
	hdr := `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `"}}`
	claims := fmt.Sprintf(`{"jti":%q,"htm":%q,"htu":%q,"iat":%d}`, jti, htm, htu, iat)
	if nonce != "" {
		claims = fmt.Sprintf(`{"jti":%q,"htm":%q,"htu":%q,"iat":%d,"nonce":%q}`, jti, htm, htu, iat, nonce)
	}
	input := base64.RawURLEncoding.EncodeToString([]byte(hdr)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sig := make([]byte, 64)
	copy(sig[32-len(r.Bytes()):32], r.Bytes())
	copy(sig[64-len(s.Bytes()):64], s.Bytes())
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestDeviceKeyLoginHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)
	sess := &consoleauth.SessionInfo{ID: ls.body["session"].(map[string]any)["id"].(string), PrincipalID: testAdminID}

	// DPoP device key.
	key, spki := deviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, sess, "phone", consoleauth.AlgDeviceDPoP, spki); f != nil {
		t.Fatalf("RegisterDeviceKey DPoP: %v", f)
	}
	now := e.clock.Now().Unix()
	htu := testOrigin + PathLogin
	// Missing nonce -> 401 CO_AUT208 + DPoP-Nonce header.
	proof := signDPoP(t, key, "POST", htu, now, "jti-http-1", "")
	rec := e.do(http.MethodPost, PathLogin, "", header{"DPoP": proof})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT208" {
		t.Fatalf("DPoP without nonce = %d %s, want 401 CO_AUT208", rec.Code, rec.Body.String())
	}
	nonce := rec.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatalf("DPoP-Nonce header is missing")
	}
	if decodeBody(t, rec)["retryable"] != true {
		t.Fatalf("CO_AUT208 must be retryable: %s", rec.Body.String())
	}
	// Retry with the nonce succeeds.
	proof = signDPoP(t, key, "POST", htu, now, "jti-http-2", nonce)
	rec = e.do(http.MethodPost, PathLogin, "", header{"DPoP": proof})
	if rec.Code != http.StatusOK {
		t.Fatalf("DPoP login = %d %s", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["session"].(map[string]any)["auth_method"] != "device_key_dpop" {
		t.Fatalf("DPoP auth_method = %s", rec.Body.String())
	}
	if sessionCookie(rec) == nil {
		t.Fatalf("DPoP login did not set the session cookie")
	}

	// RFC 9421 device key.
	key2, spki2 := deviceKey(t)
	if _, f := e.svc.RegisterDeviceKey(e.ctx, sess, "cli", consoleauth.AlgDeviceRFC9421, spki2); f != nil {
		t.Fatalf("RegisterDeviceKey RFC9421: %v", f)
	}
	spkiDER2 := spki2
	_ = spkiDER2
	keyID2 := crypto.KeyIDFromSPKI(spki2)
	body := `{}`
	sum := sha256.Sum256([]byte(body))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	rec = e.do(http.MethodPost, PathLogin, body, header{
		"Content-Digest":  digest,
		"Signature-Input": rfcInput(keyID2, now, "nonce-http-16bytes", consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagConsole),
		"Signature":       rfcSignature(t, key2, http.MethodPost, testOrigin+PathLogin, body, keyID2, now, "nonce-http-16bytes", consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagConsole, "raw"),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("RFC9421 login = %d %s", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["session"].(map[string]any)["auth_method"] != "device_key_rfc9421" {
		t.Fatalf("RFC9421 auth_method = %s", rec.Body.String())
	}

	// DER signature -> 401 CO_AUT207.
	rec = e.do(http.MethodPost, PathLogin, body, header{
		"Content-Digest":  digest,
		"Signature-Input": rfcInput(keyID2, now, "nonce-der-16bytes", consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagConsole),
		"Signature":       rfcSignature(t, key2, http.MethodPost, testOrigin+PathLogin, body, keyID2, now, "nonce-der-16bytes", consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagConsole, "der"),
	})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT207" {
		t.Fatalf("DER signature = %d %s, want 401 CO_AUT207", rec.Code, rec.Body.String())
	}
	// tag "suzume-node" -> 401 CO_AUT207.
	rec = e.do(http.MethodPost, PathLogin, body, header{
		"Content-Digest":  digest,
		"Signature-Input": rfcInput(keyID2, now, "nonce-node-16bytes", consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagNode),
		"Signature":       rfcSignature(t, key2, http.MethodPost, testOrigin+PathLogin, body, keyID2, now, "nonce-node-16bytes", consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagNode, "raw"),
	})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT207" {
		t.Fatalf("suzume-node tag = %d %s, want 401 CO_AUT207", rec.Code, rec.Body.String())
	}
}

func rfcCovered() string {
	return `"@method" "@authority" "@path" "content-digest"`
}

func rfcInput(keyID string, created int64, nonce, alg, tag string) string {
	return `sig1=(` + rfcCovered() + `);created=` + fmt.Sprintf("%d", created) +
		`;nonce="` + nonce + `";keyid="` + keyID + `";alg="` + alg + `";tag="` + tag + `"`
}

func rfcSignature(t *testing.T, key *ecdsa.PrivateKey, method, target, body, keyID string, created int64, nonce, alg, tag, sigKind string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	digestHeader := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	base := `"@method": ` + method + "\n" +
		`"@authority": ` + testHost + "\n" +
		`"@path": ` + PathLogin + "\n" +
		`"content-digest": ` + digestHeader + "\n" +
		`"@signature-params": (` + rfcCovered() + `);created=` + fmt.Sprintf("%d", created) +
		`;nonce="` + nonce + `";keyid="` + keyID + `";alg="` + alg + `";tag="` + tag + `"`
	digest := sha256.Sum256([]byte(base))
	if sigKind == "der" {
		der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		return "sig1=:" + base64.StdEncoding.EncodeToString(der) + ":"
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sig := make([]byte, 64)
	copy(sig[32-len(r.Bytes()):32], r.Bytes())
	copy(sig[64-len(s.Bytes()):64], s.Bytes())
	return "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":"
}

func TestReauthHTTPAndRequireReauthMiddleware(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	// Missing mfa_proof -> 401 CO_AUT204.
	rec := e.do(http.MethodPost, PathReauth, `{"action_scope":"oauth.decide","target_id":"req_123"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT204" {
		t.Fatalf("reauth without mfa_proof = %d %s", rec.Code, rec.Body.String())
	}
	// Single-use scope without target_id -> 400 SV_REQ102.
	rec = e.do(http.MethodPost, PathReauth, `{"action_scope":"oauth.decide"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
		t.Fatalf("reauth without target = %d %s", rec.Code, rec.Body.String())
	}

	// Valid reauth with a fresh TOTP code.
	e.clock.Advance(30 * time.Second)
	body := fmt.Sprintf(`{"action_scope":"oauth.decide","target_id":"req_123","mfa_proof":{"method":"totp","code":%q}}`, totpAt(secret, e.clock.Now()))
	rec = e.do(http.MethodPost, PathReauth, body, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("reauth = %d %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("reauth Cache-Control = %q, want no-store", cc)
	}
	res := decodeBody(t, rec)
	token, _ := res["reauth_token"].(string)
	if token == "" || res["mode"] != "single_use" || res["action_scope"] != "oauth.decide" {
		t.Fatalf("reauth body = %v", res)
	}

	// Register probe routes wrapped by the authentication middleware and
	// RequireReauth(scope, targetID).
	h := &handler{cfg: e.cfg, clock: e.clock, svc: e.svc}
	probe := func(scope, target string) http.HandlerFunc {
		next := e.svc.RequireReauth(scope, target)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpapi.WriteJSON(w, http.StatusOK, map[string]any{"probe": target})
		}))
		return h.withSession(func(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
			next.ServeHTTP(w, r)
		})
	}
	e.router.HandleFunc(http.MethodPost, "/console/v0/auth/_probe_ok", probe("oauth.decide", "req_123"))
	e.router.HandleFunc(http.MethodPost, "/console/v0/auth/_probe_other", probe("oauth.decide", "req_999"))

	withReauth := ls.secureHeaders()
	withReauth[consoleauth.ReauthHeaderName] = token
	rec = e.do(http.MethodPost, "/console/v0/auth/_probe_ok", `{}`, withReauth, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("RequireReauth first use = %d %s", rec.Code, rec.Body.String())
	}
	// Same token a second time -> 403 CO_AUT202.
	rec = e.do(http.MethodPost, "/console/v0/auth/_probe_ok", `{}`, withReauth, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("RequireReauth reuse = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// No token -> 403 CO_AUT202.
	rec = e.do(http.MethodPost, "/console/v0/auth/_probe_ok", `{}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("RequireReauth missing token = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// A fresh token for req_123 cannot satisfy target req_999.
	e.clock.Advance(30 * time.Second)
	body = fmt.Sprintf(`{"action_scope":"oauth.decide","target_id":"req_123","mfa_proof":{"method":"totp","code":%q}}`, totpAt(secret, e.clock.Now()))
	rec = e.do(http.MethodPost, PathReauth, body, ls.secureHeaders(), ls.cookie)
	token2 := decodeBody(t, rec)["reauth_token"].(string)
	hdr2 := ls.secureHeaders()
	hdr2[consoleauth.ReauthHeaderName] = token2
	rec = e.do(http.MethodPost, "/console/v0/auth/_probe_other", `{}`, hdr2, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("RequireReauth target mismatch = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
}

func TestLastCredentialProtectionHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	totpID := "totp_01JQZ0000000000000000001"
	e.seedTOTP(totpID, secret)
	ls := e.loginWithTOTP(secret)

	// List credentials.
	rec := e.do(http.MethodGet, PathCredentials, "", nil, ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), totpID) {
		t.Fatalf("credentials list = %d %s", rec.Code, rec.Body.String())
	}
	// Deleting / disabling the only MFA factor -> 409 CO_RES402. Each request
	// carries its own single-use admin.credential.manage reauth token bound to
	// the credential id.
	tok := e.reauth(ls, secret, consoleauth.ScopeAdminCredentialManage, totpID)
	rec = e.do(http.MethodDelete, "/console/v0/auth/credentials/"+totpID, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES402" {
		t.Fatalf("delete last credential = %d %s, want 409 CO_RES402", rec.Code, rec.Body.String())
	}
	tok = e.reauth(ls, secret, consoleauth.ScopeAdminCredentialManage, totpID)
	rec = e.do(http.MethodPost, "/console/v0/auth/credentials/"+totpID+"/disable", `{}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES402" {
		t.Fatalf("disable last credential = %d %s, want 409 CO_RES402", rec.Code, rec.Body.String())
	}
	// Unknown credential -> 404 CO_RES301.
	tok = e.reauth(ls, secret, consoleauth.ScopeAdminCredentialManage, "totp_missing")
	rec = e.do(http.MethodDelete, "/console/v0/auth/credentials/totp_missing", "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "CO_RES301" {
		t.Fatalf("delete unknown credential = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// With a device key added, the device key can be deleted, but the last MFA
	// factor (TOTP) is still protected.
	sess := &consoleauth.SessionInfo{ID: ls.body["session"].(map[string]any)["id"].(string), PrincipalID: testAdminID}
	_, spki := deviceKey(t)
	dk, f := e.svc.RegisterDeviceKey(e.ctx, sess, "phone", consoleauth.AlgDeviceDPoP, spki)
	if f != nil {
		t.Fatalf("RegisterDeviceKey: %v", f)
	}
	tok = e.reauth(ls, secret, consoleauth.ScopeAdminCredentialManage, dk.ID)
	rec = e.do(http.MethodDelete, "/console/v0/auth/credentials/"+dk.ID, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete device key = %d %s", rec.Code, rec.Body.String())
	}
	tok = e.reauth(ls, secret, consoleauth.ScopeAdminCredentialManage, totpID)
	rec = e.do(http.MethodDelete, "/console/v0/auth/credentials/"+totpID, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "CO_RES402" {
		t.Fatalf("delete last MFA factor = %d %s, want 409 CO_RES402", rec.Code, rec.Body.String())
	}
}

func TestCommon404And405(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(http.MethodGet, "/console/v0/auth/unknown", "", nil)
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "SV_REQ301" {
		t.Fatalf("unknown route = %d %s, want 404 SV_REQ301", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathLogin, "", nil)
	if rec.Code != http.StatusMethodNotAllowed || errorCode(t, rec) != "SV_REQ302" {
		t.Fatalf("GET login = %d %s, want 405 SV_REQ302", rec.Code, rec.Body.String())
	}
	if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "POST") {
		t.Fatalf("405 Allow header = %q, want POST", allow)
	}
	rec = e.do(http.MethodPut, PathMe, "{}", nil)
	if rec.Code != http.StatusMethodNotAllowed || errorCode(t, rec) != "SV_REQ302" {
		t.Fatalf("PUT me = %d %s, want 405 SV_REQ302", rec.Code, rec.Body.String())
	}
	// Unknown /console/v0 route under the Console profile answers the catalog
	// JSON error with no-store security headers.
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
}

func TestLoginLockoutHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	wrong := totpAt(secret, e.clock.Now().Add(-30*10*time.Second))
	for i := 0; i < 5; i++ {
		rec := e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"totp","principal":%q,"code":%q}`, testAdminNm, wrong), nil)
		if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT204" {
			t.Fatalf("failure %d = %d %s, want 401 CO_AUT204", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"totp","principal":%q,"code":%q}`, testAdminNm, wrong), nil)
	if rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "CO_AUT501" {
		t.Fatalf("locked login = %d %s, want 429 CO_AUT501", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra != "60" {
		t.Fatalf("Retry-After = %q, want 60", ra)
	}
	if decodeBody(t, rec)["retryable"] != true {
		t.Fatalf("CO_AUT501 must be retryable: %s", rec.Body.String())
	}
	// After the lock expires, a valid code logs in.
	e.clock.Advance(60 * time.Second)
	code := totpAt(secret, e.clock.Now())
	rec = e.do(http.MethodPost, PathLogin, fmt.Sprintf(`{"method":"totp","principal":%q,"code":%q}`, testAdminNm, code), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login after lock release = %d %s", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------- device key registration over HTTP (PR-S2)

func deviceKeyRegisterBody(t *testing.T, alg, pub, label string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"label": label, "alg": alg, "public_key": pub})
	if err != nil {
		t.Fatalf("marshal device key body: %v", err)
	}
	return string(b)
}

// expectedDeviceKeyJKT independently computes the RFC 7638 JWK thumbprint of
// a P-256 public key: base64url(sha256(`{"crv":"P-256","kty":"EC","x":"...","y":"..."}`)).
func expectedDeviceKeyJKT(key *ecdsa.PrivateKey) string {
	x := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.X.Bytes()))
	y := base64.RawURLEncoding.EncodeToString(pad32(key.PublicKey.Y.Bytes()))
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// TestDeviceKeyRegisterHTTP drives POST /console/v0/auth/device-keys over HTTP:
// reauth gating (single-use keys.manage target_id "new"), both algorithms,
// 201 CredentialView with key_id and jkt, the 400 SV_REQ102 / SV_REQ101
// validation rejections, the auth envelope (401 CO_AUT205, 403 CO_AUT201,
// 403 CO_AUT203), the 64 KiB body bound (413 SV_REQ501), the audit records
// (console.device_key.registered / console.device_key.denied), and a login
// with each HTTP-registered key (DPoP 2-step nonce challenge and RFC 9421).
func TestDeviceKeyRegisterHTTP(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	e.seedTOTP("totp_01JQZ0000000000000000001", secret)
	ls := e.loginWithTOTP(secret)

	dpopKey, dpopSPKI := deviceKey(t)
	dpopBody := deviceKeyRegisterBody(t, consoleauth.AlgDeviceDPoP, base64.StdEncoding.EncodeToString(dpopSPKI), "phone")

	// --- authentication envelope ------------------------------------------
	// No cookie -> 401 CO_AUT205.
	rec := e.do(http.MethodPost, PathDeviceKeys, dpopBody, nil)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT205" {
		t.Fatalf("device-keys without cookie = %d %s, want 401 CO_AUT205", rec.Code, rec.Body.String())
	}
	// AI Bearer token -> 403 CO_AUT201 before any session check.
	now := e.clock.Now().Unix()
	rawToken := "ai-device-key-token-0123456789abcdef"
	if err := e.st.InsertToken(e.ctx, store.Token{
		ID: "tok_01JQZ00000000000000000093", TokenHash: testSHA256Hex(rawToken),
		TokenType: store.TokenTypeAccess, PrincipalID: testAdminID, Audience: "mcp",
		Scope: "mcp", IssuedAt: now, ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatalf("InsertToken: %v", err)
	}
	rec = e.do(http.MethodPost, PathDeviceKeys, dpopBody, header{"Authorization": "Bearer " + rawToken})
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT201" {
		t.Fatalf("device-keys with Bearer = %d %s, want 403 CO_AUT201", rec.Code, rec.Body.String())
	}
	// Cookie session without CSRF/Origin/Sec-Fetch-Site -> 403 CO_AUT203.
	rec = e.do(http.MethodPost, PathDeviceKeys, dpopBody, nil, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT203" {
		t.Fatalf("device-keys without CSRF = %d %s, want 403 CO_AUT203", rec.Code, rec.Body.String())
	}

	// --- reauth gating (single-use keys.manage, target_id "new") -----------
	// No X-Suzume-Reauth header -> 403 CO_AUT202.
	rec = e.do(http.MethodPost, PathDeviceKeys, dpopBody, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("device-keys without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// A keys.manage token bound to another target_id -> 403 CO_AUT202.
	wrongTarget := e.reauth(ls, secret, consoleauth.ScopeKeysManage, "other")
	rec = e.do(http.MethodPost, PathDeviceKeys, dpopBody, withReauth(ls, wrongTarget), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("device-keys wrong target_id = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// --- success: ES256 (DPoP) --------------------------------------------
	tok := e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathDeviceKeys, dpopBody, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("device-keys ES256 = %d %s, want 201", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("device-keys Cache-Control = %q, want no-store", cc)
	}
	view := decodeBody(t, rec)
	wantKeyID := crypto.KeyIDFromSPKI(dpopSPKI)
	wantJKT := expectedDeviceKeyJKT(dpopKey)
	if view["type"] != "device_key" || view["alg"] != consoleauth.AlgDeviceDPoP || view["label"] != "phone" || view["status"] != "active" {
		t.Fatalf("device-keys ES256 view = %v", view)
	}
	if !strings.HasPrefix(wantKeyID, "sha256:") || view["key_id"] != wantKeyID || view["jkt"] != wantJKT {
		t.Fatalf("device-keys ES256 key_id/jkt = %v / %v, want %s / %s", view["key_id"], view["jkt"], wantKeyID, wantJKT)
	}
	dpopID, _ := view["id"].(string)
	if dpopID == "" || !strings.HasPrefix(dpopID, "dk_") {
		t.Fatalf("device-keys ES256 id = %q", dpopID)
	}
	if int64(view["created_at"].(float64)) != e.clock.Now().Unix() {
		t.Fatalf("device-keys created_at = %v, want %d", view["created_at"], e.clock.Now().Unix())
	}
	// Reusing the spent single-use reauth token -> 403 CO_AUT202.
	rec = e.do(http.MethodPost, PathDeviceKeys, dpopBody, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
		t.Fatalf("device-keys reused reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// --- success: ecdsa-p256-sha256 (RFC 9421) ----------------------------
	rfcKey, rfcSPKI := deviceKey(t)
	rfcBody := deviceKeyRegisterBody(t, consoleauth.AlgDeviceRFC9421, base64.StdEncoding.EncodeToString(rfcSPKI), "cli")
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathDeviceKeys, rfcBody, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("device-keys ecdsa-p256-sha256 = %d %s, want 201", rec.Code, rec.Body.String())
	}
	view = decodeBody(t, rec)
	if view["alg"] != consoleauth.AlgDeviceRFC9421 || view["label"] != "cli" || view["status"] != "active" || view["type"] != "device_key" {
		t.Fatalf("device-keys RFC9421 view = %v", view)
	}
	rfcKeyID := crypto.KeyIDFromSPKI(rfcSPKI)
	if view["key_id"] != rfcKeyID || view["jkt"] != expectedDeviceKeyJKT(rfcKey) {
		t.Fatalf("device-keys RFC9421 key_id/jkt = %v / %v, want %s / %s", view["key_id"], view["jkt"], rfcKeyID, expectedDeviceKeyJKT(rfcKey))
	}

	// --- validation rejections ---------------------------------------------
	tryRegister := func(alg string, spki []byte) *httptest.ResponseRecorder {
		t.Helper()
		b := deviceKeyRegisterBody(t, alg, base64.StdEncoding.EncodeToString(spki), "bad")
		tk := e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
		return e.do(http.MethodPost, PathDeviceKeys, b, withReauth(ls, tk), ls.cookie)
	}
	want102 := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ102" {
			t.Fatalf("%s = %d %s, want 400 SV_REQ102", name, rec.Code, rec.Body.String())
		}
	}
	// Ed25519 public key.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey(ed25519): %v", err)
	}
	want102("Ed25519 public_key", tryRegister(consoleauth.AlgDeviceDPoP, edSPKI))
	// Unknown alg.
	_, otherSPKI := deviceKey(t)
	want102("invalid alg", tryRegister("EdDSA", otherSPKI))
	// Invalid base64 public_key.
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathDeviceKeys,
		deviceKeyRegisterBody(t, consoleauth.AlgDeviceDPoP, "!!!not-base64!!!", "bad"), withReauth(ls, tok), ls.cookie)
	want102("invalid base64", rec)
	// Duplicate key (key_id/jkt already registered): same alg and the other alg.
	want102("duplicate ES256", tryRegister(consoleauth.AlgDeviceDPoP, dpopSPKI))
	want102("duplicate ecdsa-p256-sha256", tryRegister(consoleauth.AlgDeviceRFC9421, dpopSPKI))

	// Malformed JSON and unknown fields -> 400 SV_REQ101.
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathDeviceKeys, `{not json`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ101" {
		t.Fatalf("malformed JSON = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	rec = e.do(http.MethodPost, PathDeviceKeys,
		`{"alg":"ES256","public_key":"AAAA","extra":true}`, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "SV_REQ101" {
		t.Fatalf("unknown field = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}

	// Body over the 64 KiB bound -> 413 SV_REQ501.
	tok = e.reauth(ls, secret, consoleauth.ScopeKeysManage, "new")
	huge := `{"alg":"ES256","public_key":"` + strings.Repeat("A", 70*1024) + `"}`
	rec = e.do(http.MethodPost, PathDeviceKeys, huge, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec) != "SV_REQ501" {
		t.Fatalf("oversized body = %d %s, want 413 SV_REQ501", rec.Code, rec.Body.String())
	}

	// --- audit records -----------------------------------------------------
	rows, err := e.st.ListAuditLogs(e.ctx, 500)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	var registered, denied int
	sawDPoP := false
	for _, row := range rows {
		switch row.Action {
		case audit.ActionConsoleDeviceKeyRegistered:
			registered++
			if row.Outcome != audit.OutcomeSuccess || row.ActorType != audit.ActorOwner || row.ActorID != testAdminID || row.TargetType != "device_key" {
				t.Errorf("registered audit row = %+v", row.AuditLog)
			}
			if row.TargetID == dpopID {
				sawDPoP = true
				if row.RequestID == "" || row.IPHash == "" {
					t.Errorf("registered audit row missing request_id/ip_hash: %+v", row.AuditLog)
				}
				if !strings.Contains(row.DetailJSON, wantKeyID) || !strings.Contains(row.DetailJSON, wantJKT) || !strings.Contains(row.DetailJSON, `"alg":"ES256"`) {
					t.Errorf("registered audit detail = %s", row.DetailJSON)
				}
				if strings.Contains(row.DetailJSON, base64.StdEncoding.EncodeToString(dpopSPKI)) {
					t.Errorf("registered audit detail leaks the public key: %s", row.DetailJSON)
				}
			}
		case audit.ActionConsoleDeviceKeyDenied:
			denied++
			if row.Outcome != audit.OutcomeDenied && row.Outcome != audit.OutcomeFailure {
				t.Errorf("denied audit outcome = %q", row.Outcome)
			}
		}
	}
	if registered != 2 {
		t.Errorf("console.device_key.registered rows = %d, want 2", registered)
	}
	if !sawDPoP {
		t.Errorf("no registered audit row for the ES256 device key %s", dpopID)
	}
	if denied != 7 {
		t.Errorf("console.device_key.denied rows = %d, want 7", denied)
	}

	// --- login with the HTTP-registered keys ------------------------------
	// DPoP ES256: missing nonce -> 401 CO_AUT208 + DPoP-Nonce, retry -> 200.
	loginNow := e.clock.Now().Unix()
	htu := testOrigin + PathLogin
	proof := signDPoP(t, dpopKey, "POST", htu, loginNow, "jti-reg-dpop-1", "")
	rec = e.do(http.MethodPost, PathLogin, "", header{"DPoP": proof})
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec) != "CO_AUT208" {
		t.Fatalf("DPoP login without nonce = %d %s, want 401 CO_AUT208", rec.Code, rec.Body.String())
	}
	nonce := rec.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatalf("DPoP-Nonce header is missing")
	}
	proof = signDPoP(t, dpopKey, "POST", htu, loginNow, "jti-reg-dpop-2", nonce)
	rec = e.do(http.MethodPost, PathLogin, "", header{"DPoP": proof})
	if rec.Code != http.StatusOK {
		t.Fatalf("DPoP login with HTTP-registered key = %d %s", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["session"].(map[string]any)["auth_method"] != "device_key_dpop" {
		t.Fatalf("DPoP auth_method = %s", rec.Body.String())
	}
	if sessionCookie(rec) == nil {
		t.Fatalf("DPoP login with HTTP-registered key did not set the session cookie")
	}

	// RFC 9421 ecdsa-p256-sha256: signed login -> 200.
	loginBody := `{}`
	sum := sha256.Sum256([]byte(loginBody))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	rfcNonce := "nonce-hw-reg-16bytes"
	rec = e.do(http.MethodPost, PathLogin, loginBody, header{
		"Content-Digest":  digest,
		"Signature-Input": rfcInput(rfcKeyID, loginNow, rfcNonce, consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagConsole),
		"Signature":       rfcSignature(t, rfcKey, http.MethodPost, testOrigin+PathLogin, loginBody, rfcKeyID, loginNow, rfcNonce, consoleauth.AlgDeviceRFC9421, consoleauth.RFC9421TagConsole, "raw"),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("RFC9421 login with HTTP-registered key = %d %s", rec.Code, rec.Body.String())
	}
	if decodeBody(t, rec)["session"].(map[string]any)["auth_method"] != "device_key_rfc9421" {
		t.Fatalf("RFC9421 auth_method = %s", rec.Body.String())
	}
	if sessionCookie(rec) == nil {
		t.Fatalf("RFC9421 login with HTTP-registered key did not set the session cookie")
	}
}
