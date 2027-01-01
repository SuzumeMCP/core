package consoleauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

const (
	testOrigin   = "https://mcp.example.test"
	testHost     = "mcp.example.test"
	testAdminID  = "owner_01JQZ0000000000000000000A"
	testAdminNm  = "admin"
	testClientIP = "192.0.2.10:4321"
	testUA       = "ConsoleTestBrowser/1.0"
)

type testEnv struct {
	t     *testing.T
	ctx   context.Context
	clock *platform.FakeClock
	cfg   *config.Config
	st    *store.Store
	kek   *crypto.KEK
	svc   *Service
	salt  []byte
}

func newTestKEK(t *testing.T) *crypto.KEK {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: path, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	return kek
}

func newTestEnv(t *testing.T, mutate func(*config.Config)) *testEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1767225600, 0)) // 2026-01-01T00:00:00Z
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
	kek := newTestKEK(t)
	salt := bytes.Repeat([]byte{0x5a}, 32)
	svc, err := NewService(Options{
		Store: st, Config: cfg, Clock: clock, KEK: kek, IPHashSalt: salt,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return &testEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, kek: kek, svc: svc, salt: salt}
}

// newRequest builds a request to the Console login endpoints with the test
// origin/host, client IP and User-Agent.
func (e *testEnv) newRequest(method, path, body, ua string) *http.Request {
	e.t.Helper()
	var rdr *bytes.Reader
	if body != "" {
		rdr = bytes.NewReader([]byte(body))
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, testOrigin+path, rdr)
	req.RemoteAddr = testClientIP
	if ua == "" {
		ua = testUA
	}
	req.Header.Set("User-Agent", ua)
	return req
}

// addTOTP stores an active TOTP credential for principalID with secret and
// returns its id.
func (e *testEnv) addTOTP(principalID string, secret []byte) string {
	e.t.Helper()
	id, err := e.svc.ids.New(platform.PrefixTOTP)
	if err != nil {
		e.t.Fatalf("id: %v", err)
	}
	enc, err := crypto.Seal(e.kek, totpAAD(id), secret)
	if err != nil {
		e.t.Fatalf("Seal: %v", err)
	}
	if err := e.st.CreateTotpCredential(e.ctx, store.TotpCredential{
		ID: id, AdminPrincipalID: principalID, SecretEnc: enc,
		Status: "active", CreatedAt: e.clock.Now().Unix(),
	}); err != nil {
		e.t.Fatalf("CreateTotpCredential: %v", err)
	}
	return id
}

// loginTOTP logs in with the current step's TOTP code.
func (e *testEnv) loginTOTP(secret []byte, path string) *LoginResult {
	e.t.Helper()
	code := TOTPCodeAt(secret, e.clock.Now())
	res, f := e.svc.LoginTOTP(e.ctx, testAdminNm, code, e.newRequest(http.MethodPost, path, "", ""))
	if f != nil {
		e.t.Fatalf("LoginTOTP: %v (retry=%d)", f, f.RetryAfter)
	}
	return res
}

// requestWithSession returns a request carrying the session cookie and, for
// unsafe methods, a valid CSRF header, Origin and Sec-Fetch-Site.
func (e *testEnv) requestWithSession(method, path string, res *LoginResult, body string) *http.Request {
	req := e.newRequest(method, path, body, "")
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: res.SessionToken})
	if IsUnsafeMethod(method) {
		req.Header.Set(CSRFHeaderName, res.CSRFToken)
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	return req
}

func (e *testEnv) sessionInfo(res *LoginResult) *SessionInfo {
	return &SessionInfo{
		ID: res.Session.ID, PrincipalID: res.Principal.ID, AuthMethod: res.Session.AuthMethod,
		CSRFTokenHash: sha256Hex(res.CSRFToken), CreatedAt: res.Session.CreatedAt,
		LastSeenAt: res.Session.LastSeenAt, IdleExpiresAt: res.Session.IdleExpiresAt,
		MaxExpiresAt: res.Session.MaxExpiresAt,
	}
}

// ---------------------------------------------------------------- CBOR / WebAuthn test authenticator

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
		out := []byte{m | 27}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		return append(out, b[:]...)
	}
}

func cborUint(n uint64) []byte { return cborHead(0, n) }

// cborNeg encodes a negative integer n (n < 0).
func cborNeg(n int64) []byte { return cborHead(1, uint64(-1-n)) }

func cborBytes(b []byte) []byte {
	out := cborHead(2, uint64(len(b)))
	return append(out, b...)
}

func cborText(s string) []byte {
	out := cborHead(3, uint64(len(s)))
	return append(out, s...)
}

func cborMap(pairs ...[]byte) []byte {
	out := cborHead(5, uint64(len(pairs)/2))
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

type softAuthenticator struct {
	credID    []byte
	key       *ecdsa.PrivateKey
	userID    []byte
	signCount uint32
	flags     byte // 0 means UP|UV (0x05)
}

var base64RawURLStd = base64.RawURLEncoding

func newSoftAuthenticator(t *testing.T, userID []byte) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return &softAuthenticator{credID: credID, key: key, userID: userID}
}

func (a *softAuthenticator) coseKey() []byte {
	x := pad32(a.key.PublicKey.X)
	y := pad32(a.key.PublicKey.Y)
	return cborMap(
		cborUint(1), cborUint(2),
		cborUint(3), cborNeg(-7),
		cborNeg(-1), cborUint(1),
		cborNeg(-2), cborBytes(x),
		cborNeg(-3), cborBytes(y),
	)
}

// beginChallenge extracts the challenge string and challenge_id from a
// WebAuthn begin response object.
func beginChallenge(t *testing.T, v any) (challengeB64 string, challengeID string) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal begin: %v", err)
	}
	var out struct {
		ChallengeID string `json:"challenge_id"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal begin: %v", err)
	}
	return out.PublicKey.Challenge, out.ChallengeID
}

// registration builds a WebAuthn registration response (attestation fmt none).
func (a *softAuthenticator) registration(challengeB64, origin, rpID string) []byte {
	clientData := `{"type":"webauthn.create","challenge":"` + challengeB64 + `","origin":"` + origin + `","crossOrigin":false}`
	rpHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, 0, 128)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x45) // UP | UV | AT (attested credential data)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], a.signCount)
	authData = append(authData, counter[:]...)
	authData = append(authData, make([]byte, 16)...) // AAGUID = 0
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, a.credID...)
	authData = append(authData, a.coseKey()...)
	attObj := cborMap(
		cborText("fmt"), cborText("none"),
		cborText("attStmt"), cborMap(),
		cborText("authData"), cborBytes(authData),
	)
	resp := map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(clientData)),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal"},
		},
		"authenticatorAttachment": "platform",
	}
	out, _ := json.Marshal(resp)
	return out
}

// assertion builds a WebAuthn assertion response signed with the credential key.
func (a *softAuthenticator) assertion(challengeB64, origin, rpID string) []byte {
	clientData := `{"type":"webauthn.get","challenge":"` + challengeB64 + `","origin":"` + origin + `","crossOrigin":false}`
	rpHash := sha256.Sum256([]byte(rpID))
	a.signCount++
	flags := a.flags
	if flags == 0 {
		flags = 0x05 // UP | UV
	}
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], a.signCount)
	authData = append(authData, counter[:]...)
	clientHash := sha256.Sum256([]byte(clientData))
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		panic(err)
	}
	resp := map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(a.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString([]byte(clientData)),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        base64.RawURLEncoding.EncodeToString(a.userID),
		},
	}
	out, _ := json.Marshal(resp)
	return out
}

// ---------------------------------------------------------------- device key helpers

// testDeviceKey generates a P-256 key and returns the private key plus its
// SPKI DER, key_id ('sha256:'+hex(sha256(SPKI))), and RFC 7638 thumbprint.
func testDeviceKey(t *testing.T) (*ecdsa.PrivateKey, []byte, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	keyID := crypto.KeyIDFromSPKI(spki)
	jkt := jwkThumbprintP256(&key.PublicKey)
	return key, spki, keyID, jkt
}

func jwkJSON(pub *ecdsa.PublicKey, private bool) string {
	x := base64.RawURLEncoding.EncodeToString(pad32(pub.X))
	y := base64.RawURLEncoding.EncodeToString(pad32(pub.Y))
	if private {
		return `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `","d":"AAAA"}`
	}
	return `{"kty":"EC","crv":"P-256","x":"` + x + `","y":"` + y + `"}`
}

// signDPoP builds a DPoP proof JWT for method/htu with the given claims.
func signDPoP(t *testing.T, key *ecdsa.PrivateKey, jwk, htm, htu string, iat int64, jti, nonce string) string {
	t.Helper()
	header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": json.RawMessage(jwk)}
	claims := map[string]any{"jti": jti, "htm": htm, "htu": htu, "iat": iat}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	rb, sb := r.Bytes(), s.Bytes()
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):64], sb)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func dpopSignature(t *testing.T, key *ecdsa.PrivateKey, signingInput string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	rb, sb := r.Bytes(), s.Bytes()
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):64], sb)
	return base64.RawURLEncoding.EncodeToString(sig)
}

// signRFC9421 builds Signature-Input and Signature headers for r over the
// mandatory components plus content-digest when body is non-empty.
func signRFC9421(t *testing.T, key *ecdsa.PrivateKey, r *http.Request, body []byte, keyID, alg, tag, nonce string, created int64, overrideComps, overrideSig string) (string, string) {
	t.Helper()
	comps := []string{"@method", "@authority", "@path"}
	if r.URL.RawQuery != "" {
		comps = append(comps, "@query")
	}
	if len(body) > 0 && overrideComps == "" {
		comps = append(comps, "content-digest")
		sum := sha256.Sum256(body)
		r.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	}
	if overrideComps != "" {
		comps = nil
		for i := 0; i < len(overrideComps); i++ {
			if overrideComps[i] != '"' {
				continue
			}
			end := strings.IndexByte(overrideComps[i+1:], '"')
			if end < 0 {
				break
			}
			comps = append(comps, overrideComps[i+1:i+1+end])
			i = i + 1 + end
		}
	}
	compsText := "("
	for i, c := range comps {
		if i > 0 {
			compsText += " "
		}
		compsText += `"` + c + `"`
	}
	compsText += ")"
	paramsText := ";created=" + itoa(created) + `;nonce="` + nonce + `";keyid="` + keyID + `";alg="` + alg + `";tag="` + tag + `"`
	var base string
	for _, c := range comps {
		val, ok := componentValue(c, r, body)
		if !ok {
			val = ""
		}
		base += `"` + c + `": ` + val + "\n"
	}
	base += `"@signature-params": ` + compsText + paramsText
	var sigB64 string
	if overrideSig == "der" {
		digest := sha256.Sum256([]byte(base))
		der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatalf("SignASN1: %v", err)
		}
		sigB64 = base64.StdEncoding.EncodeToString(der)
	} else {
		digest := sha256.Sum256([]byte(base))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		sig := make([]byte, 64)
		rb, sb := r.Bytes(), s.Bytes()
		copy(sig[32-len(rb):32], rb)
		copy(sig[64-len(sb):64], sb)
		sigB64 = base64.StdEncoding.EncodeToString(sig)
	}
	input := `sig1=` + compsText + paramsText
	sig := "sig1=:" + sigB64 + ":"
	r.Header.Set("Signature-Input", input)
	r.Header.Set("Signature", sig)
	return input, sig
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [24]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func trimQuotes(s string) string {
	s = string(bytes.TrimSpace([]byte(s)))
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	if len(s) > 2 && s[0] == '(' && s[len(s)-1] == ')' {
		return trimQuotes(s[1 : len(s)-1])
	}
	return s
}

// ensure os import is used in builds where helpers change.
var _ = os.Getenv
