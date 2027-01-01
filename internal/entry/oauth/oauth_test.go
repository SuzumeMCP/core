package oauthentry

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

const (
	testPublicURL   = "https://mcp.example.test"
	testOwnerID     = "owner_test"
	testRedirectURI = "https://client.example.test/callback"
)

// testEnv is one isolated OAuth entry environment: SQLite store, oauth
// service, router with the OAuth routes, and a captured logger.
type testEnv struct {
	t         *testing.T
	ctx       context.Context
	clock     *platform.FakeClock
	cfg       *config.Config
	st        *store.Store
	svc       *oauth.Service
	router    *httpapi.Router
	logBuf    *syncBuffer
	transport *fakeTransport
	iat       string
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeTransport is a scriptable RoundTripper for CIMD fetch tests.
type fakeTransport struct {
	mu       sync.Mutex
	handler  func(req *http.Request) (*http.Response, error)
	requests []string
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req.URL.String())
	h := f.handler
	f.mu.Unlock()
	if h == nil {
		return response(http.StatusNotFound, "text/plain", "not found"), nil
	}
	return h(req)
}

func (f *fakeTransport) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func response(status int, contentType, body string) *http.Response {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func newTestEnv(t *testing.T, mutate func(*config.Config), rt http.RoundTripper) *testEnv {
	t.Helper()
	return newTestEnvWithLimits(t, mutate, rt, RateLimits{})
}

func newTestEnvWithLimits(t *testing.T, mutate func(*config.Config), rt http.RoundTripper, limits RateLimits) *testEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1767225600, 0)) // 2026-01-01T00:00:00Z
	cfg := config.Default()
	cfg.PublicURL = testPublicURL
	cfg.OAuth.DCRMode = config.DCROpen
	cfg.OAuth.CIMDEnabled = true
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
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: testOwnerID, Kind: "owner", Name: "owner", Status: "active",
		IsConsoleAdmin: true, CreatedAt: clock.Now().Unix(), UpdatedAt: clock.Now().Unix(),
	}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, nil))
	secrets := oauth.Secrets{
		CodeHMAC:      bytes.Repeat([]byte{0x41}, 32),
		DPoPNonceHMAC: bytes.Repeat([]byte{0x42}, 32),
	}
	if rt == nil {
		rt = &fakeTransport{}
	}
	ft, _ := rt.(*fakeTransport)
	iatBytes := make([]byte, 24)
	if _, err := rand.Read(iatBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	iat := base64.RawURLEncoding.EncodeToString(iatBytes)
	svc, err := oauth.NewService(oauth.Options{
		Store:              st,
		Config:             cfg,
		Clock:              clock,
		Secrets:            secrets,
		Logger:             logger,
		CIMDTransport:      rt,
		InitialAccessToken: iat,
	})
	if err != nil {
		t.Fatalf("oauth.NewService: %v", err)
	}
	router := httpapi.NewRouter(httpapi.Options{Config: cfg, Clock: clock, Logger: logger})
	if err := Register(router, Options{Config: cfg, Clock: clock, Logger: logger, Service: svc, RateLimits: limits}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return &testEnv{
		t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, svc: svc,
		router: router, logBuf: logBuf, transport: ft, iat: iat,
	}
}

func (e *testEnv) do(method, path string, body string, contentType string, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "https://mcp.example.test"+path, rdr)
	req.RemoteAddr = "192.0.2.10:4321"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) doForm(path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, path, form.Encode(), "application/x-www-form-urlencoded", headers)
}

// dcr registers a client through POST /register and returns the parsed
// response. It fails the test unless the status is 201.
func (e *testEnv) dcr(body map[string]any, bearer string) (int, map[string]any) {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	headers := map[string]string{}
	if bearer != "" {
		headers["Authorization"] = "Bearer " + bearer
	}
	rec := e.do(http.MethodPost, PathRegister, string(raw), "application/json", headers)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *testEnv) mustDCR(body map[string]any) map[string]any {
	e.t.Helper()
	code, out := e.dcr(body, "")
	if code != http.StatusCreated {
		e.t.Fatalf("DCR status = %d body=%v, want 201", code, out)
	}
	return out
}

var (
	reRequestID = regexp.MustCompile(`data-request-id="([^"]+)"`)
	reCode8     = regexp.MustCompile(`id="code">([0-9]{8})<`)
)

// authorize performs GET /authorize and returns the response plus the parsed
// request_id, displayed 8-digit code and waiting cookie.
func (e *testEnv) authorize(params url.Values) (*httptest.ResponseRecorder, string, string, string) {
	e.t.Helper()
	rec := e.do(http.MethodGet, PathAuthorize+"?"+params.Encode(), "", "", nil)
	if rec.Code != http.StatusOK {
		return rec, "", "", ""
	}
	html := rec.Body.String()
	rid := ""
	if m := reRequestID.FindStringSubmatch(html); m != nil {
		rid = m[1]
	}
	code := ""
	if m := reCode8.FindStringSubmatch(html); m != nil {
		code = m[1]
	}
	cookie := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == oauth.WaitCookieName {
			cookie = c.Value
		}
	}
	return rec, rid, code, cookie
}

func (e *testEnv) status(requestID, cookie string) *httptest.ResponseRecorder {
	e.t.Helper()
	headers := map[string]string{}
	if cookie != "" {
		headers["Cookie"] = oauth.WaitCookieName + "=" + cookie
	}
	return e.do(http.MethodGet, PathAuthorizeStatus+"?request_id="+url.QueryEscape(requestID), "", "", headers)
}

func (e *testEnv) approve(requestID string) {
	e.t.Helper()
	if derr := e.svc.DecideAuthorization(e.ctx, oauth.Decision{
		RequestID: requestID, Approve: true, DecidedBy: testOwnerID,
	}); derr != nil {
		e.t.Fatalf("DecideAuthorization approve: %v", derr)
	}
}

func (e *testEnv) deny(requestID string) {
	e.t.Helper()
	if derr := e.svc.DecideAuthorization(e.ctx, oauth.Decision{
		RequestID: requestID, Approve: false, DecidedBy: testOwnerID, Reason: "denied in test",
	}); derr != nil {
		e.t.Fatalf("DecideAuthorization deny: %v", derr)
	}
}

// --- PKCE and DPoP helpers -----------------------------------------------

func newVerifier() string {
	b := make([]byte, 40)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type dpopKey struct {
	priv *ecdsa.PrivateKey
	x, y string
}

func newDPoPKey(t *testing.T) *dpopKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pad := func(v *big.Int) string {
		b := make([]byte, 32)
		v.FillBytes(b)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return &dpopKey{priv: priv, x: pad(priv.X), y: pad(priv.Y)}
}

func (k *dpopKey) jwk() map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": k.x, "y": k.y}
}

type dpopOpts struct {
	htm, htu, nonce, ath, typ, alg string
	iat                            int64
	jti                            string
	extraJWK                       map[string]any
	jwkOverride                    map[string]any
}

func (k *dpopKey) proof(t *testing.T, o dpopOpts) string {
	t.Helper()
	if o.typ == "" {
		o.typ = "dpop+jwt"
	}
	if o.alg == "" {
		o.alg = "ES256"
	}
	if o.jti == "" {
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		o.jti = base64.RawURLEncoding.EncodeToString(b)
	}
	if o.iat == 0 {
		o.iat = time.Now().Unix()
	}
	jwk := o.jwkOverride
	if jwk == nil {
		jwk = k.jwk()
		for kk, vv := range o.extraJWK {
			jwk[kk] = vv
		}
	}
	header := map[string]any{"typ": o.typ, "alg": o.alg, "jwk": jwk}
	payload := map[string]any{"jti": o.jti, "htm": o.htm, "htu": o.htu, "iat": o.iat}
	if o.nonce != "" {
		payload["nonce"] = o.nonce
	}
	if o.ath != "" {
		payload["ath"] = o.ath
	}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig := signES256(t, k.priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

// ensure time package stays used for helper iat values.
var _ = time.Now
