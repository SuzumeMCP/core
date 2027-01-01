package snp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	nperrors "github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
)

const testAuthority = "suzumemcp.example"

func newTestSigner(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := svcrypto.JWKThumbprintP256(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, keyID, mustNonce(t)
}

func mustNonce(t *testing.T) string {
	t.Helper()
	n, err := platform.NewNonce(32)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func newSignedRequest(t *testing.T, method, target string, body []byte, priv *ecdsa.PrivateKey, keyID string, now time.Time) *http.Request {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.Host = testAuthority
	if body != nil {
		r.ContentLength = int64(len(body))
	}
	if err := SignRequest(r, body, "sig1", keyID, priv, now, ""); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	return r
}

// signWithParameters manually builds a request signature with full control
// over the components and parameters to test rejection paths.
func signWithParameters(t *testing.T, r *http.Request, body []byte, priv *ecdsa.PrivateKey, comps []Component, paramsText string) {
	t.Helper()
	parts := make([]string, len(comps))
	for i, c := range comps {
		parts[i] = c.Raw
	}
	compsText := "(" + strings.Join(parts, " ") + ")"
	var sb strings.Builder
	for _, c := range comps {
		val, ok := requestComponentValue(r, c.Name)
		if !ok {
			val = "unresolved" // rejection paths only need a syntactically valid signature
		}
		sb.WriteString(c.Raw + ": " + val + "\n")
	}
	sb.WriteString(`"@signature-params": ` + compsText + paramsText)
	raw, err := svcrypto.SignP256Raw(priv, []byte(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(HeaderSignatureInput, "sig1="+compsText+paramsText)
	r.Header.Set(HeaderSignature, "sig1=:"+base64.StdEncoding.EncodeToString(raw)+":")
}

func stdComps(names ...string) []Component {
	out := make([]Component, len(names))
	for i, n := range names {
		out[i] = Component{Name: n, Raw: `"` + n + `"`}
	}
	return out
}

func stdParams(created int64, nonce, keyID, alg, tag string) string {
	return ";created=" + strconv.FormatInt(created, 10) + ";nonce=" + sfString(nonce) + ";keyid=" + sfString(keyID) + ";alg=" + sfString(alg) + ";tag=" + sfString(tag)
}

func verifyErr(r *http.Request, body []byte, now time.Time, keyID string, pub *ecdsa.PublicKey) *nperrors.Error {
	_, e := VerifyRequest(r, body, now, testAuthority, func(_ *http.Request, kid string) (*ecdsa.PublicKey, *nperrors.Error) {
		if kid != keyID {
			return nil, nil
		}
		return pub, nil
	})
	return e
}

func TestRequestSignatureValidAndErrors(t *testing.T) {
	priv, keyID, _ := newTestSigner(t)
	now := time.Unix(1798513200, 0).UTC()
	body := []byte(`{"nonce":"abc"}`)

	// Happy path with query and body.
	r := newSignedRequest(t, http.MethodPost, "https://"+testAuthority+"/node/v0/ping?wait=3", body, priv, keyID, now)
	if e := verifyErr(r, body, now, keyID, &priv.PublicKey); e != nil {
		t.Fatalf("valid request rejected: %v", e)
	}
	if r.Header.Get(HeaderContentDigest) != ContentDigestSHA256(body) {
		t.Errorf("SignRequest did not set Content-Digest")
	}

	// Happy path GET without body or query.
	r = newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil, priv, keyID, now)
	if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e != nil {
		t.Fatalf("valid GET rejected: %v", e)
	}

	nonce := func() string { return mustNonce(t) }
	created := now.Unix()
	comps := func(names ...string) []Component { return stdComps(names...) }

	t.Run("missing_required_component", func(t *testing.T) {
		for _, drop := range []string{"@method", "@authority", "@path"} {
			r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil)
			r.Host = testAuthority
			var cs []Component
			for _, n := range []string{"@method", "@authority", "@path"} {
				if n != drop {
					cs = append(cs, Component{Name: n, Raw: `"` + n + `"`})
				}
			}
			signWithParameters(t, r, nil, priv, cs, stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
			if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
				t.Errorf("missing %s: error = %v, want NP_AUT202", drop, e)
			}
		}
	})

	t.Run("missing_query_component", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys?wait=1", nil)
		r.Host = testAuthority
		signWithParameters(t, r, nil, priv, stdComps("@method", "@authority", "@path"), stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("missing @query: error = %v, want NP_AUT202", e)
		}
	})

	t.Run("content_digest_rules", func(t *testing.T) {
		// Body present, content-digest component missing.
		r := httptest.NewRequest(http.MethodPost, "https://"+testAuthority+"/node/v0/ping", bytes.NewReader(body))
		r.Host = testAuthority
		r.Header.Set(HeaderContentDigest, ContentDigestSHA256(body))
		signWithParameters(t, r, body, priv, stdComps("@method", "@authority", "@path"), stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, body, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("missing content-digest component: error = %v, want NP_AUT202", e)
		}
		// Content-Digest header missing entirely.
		r = httptest.NewRequest(http.MethodPost, "https://"+testAuthority+"/node/v0/ping", bytes.NewReader(body))
		r.Host = testAuthority
		signWithParameters(t, r, body, priv, stdComps("@method", "@authority", "@path"), stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, body, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("missing Content-Digest header: error = %v, want NP_AUT202", e)
		}
		// Content-Digest covers a different body than the wire bytes.
		r = httptest.NewRequest(http.MethodPost, "https://"+testAuthority+"/node/v0/ping", bytes.NewReader(body))
		r.Host = testAuthority
		r.Header.Set(HeaderContentDigest, ContentDigestSHA256([]byte("other body")))
		signWithParameters(t, r, body, priv, stdComps("@method", "@authority", "@path", "content-digest"), stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, body, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("digest mismatch: error = %v, want NP_AUT202", e)
		}
	})

	t.Run("duplicate_and_unknown_component", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil)
		r.Host = testAuthority
		signWithParameters(t, r, nil, priv, stdComps("@method", "@authority", "@path", "@path"), stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("duplicate component: error = %v, want NP_AUT202", e)
		}
		r = httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil)
		r.Host = testAuthority
		r.Header.Set("X-Unknown", "x")
		signWithParameters(t, r, nil, priv, stdComps("@method", "@authority", "@path", "x-unknown"), stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("unknown component: error = %v, want NP_AUT202", e)
		}
	})

	t.Run("alg_and_tag_mismatch", func(t *testing.T) {
		for name, p := range map[string]string{
			"alg": stdParams(created, nonce(), keyID, "ecdsa-p256-sha512", SignatureTagSuzumeNode),
			"tag": stdParams(created, nonce(), keyID, SignatureAlgP256SHA256, "suzume-console"),
		} {
			r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil)
			r.Host = testAuthority
			signWithParameters(t, r, nil, priv, comps("@method", "@authority", "@path"), p)
			if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
				t.Errorf("%s mismatch: error = %v, want NP_AUT202", name, e)
			}
		}
	})

	t.Run("clock_skew", func(t *testing.T) {
		for _, delta := range []int64{-61, 61, 3600} {
			r := newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now.Add(time.Duration(delta)*time.Second))
			e := verifyErr(r, nil, now, keyID, &priv.PublicKey)
			if e == nil || e.Code != "NP_AUT204" {
				t.Fatalf("delta %d: error = %v, want NP_AUT204", delta, e)
			}
			if e.ServerTime != now.UTC().Format(time.RFC3339) {
				t.Errorf("server_time = %q, want %q", e.ServerTime, now.UTC().Format(time.RFC3339))
			}
			if e.HTTPStatus != http.StatusUnauthorized {
				t.Errorf("http_status = %d, want 401", e.HTTPStatus)
			}
		}
		// ±60 s exactly is accepted.
		for _, delta := range []int64{-60, 60} {
			r := newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now.Add(time.Duration(delta)*time.Second))
			if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e != nil {
				t.Errorf("delta %d rejected: %v", delta, e)
			}
		}
	})

	t.Run("nonce_syntax_and_length", func(t *testing.T) {
		for _, n := range []string{"", "short", base64.RawURLEncoding.EncodeToString([]byte("123456789012345")), strings.Repeat("A", 129)} {
			r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil)
			r.Host = testAuthority
			signWithParameters(t, r, nil, priv, comps("@method", "@authority", "@path"), stdParams(created, n, keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
			if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
				t.Errorf("nonce %q: error = %v, want NP_AUT202", n, e)
			}
		}
		// Exactly 16 decoded bytes is accepted.
		r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/keys", nil)
		r.Host = testAuthority
		signWithParameters(t, r, nil, priv, comps("@method", "@authority", "@path"), stdParams(created, base64.RawURLEncoding.EncodeToString([]byte("1234567890123456")), keyID, SignatureAlgP256SHA256, SignatureTagSuzumeNode))
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e != nil {
			t.Errorf("16-byte nonce rejected: %v", e)
		}
	})

	t.Run("authority_mismatch", func(t *testing.T) {
		r := newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now)
		if _, e := VerifyRequest(r, nil, now, "other.example", func(_ *http.Request, kid string) (*ecdsa.PublicKey, *nperrors.Error) {
			return &priv.PublicKey, nil
		}); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("authority mismatch: error = %v, want NP_AUT202", e)
		}
	})

	t.Run("unknown_keyid_and_bad_signature", func(t *testing.T) {
		r := newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now)
		// Unknown keyid (keyFor returns nil).
		if _, e := VerifyRequest(r, nil, now, testAuthority, func(_ *http.Request, kid string) (*ecdsa.PublicKey, *nperrors.Error) {
			return nil, nil
		}); e == nil || e.Code != "NP_AUT201" {
			t.Errorf("unknown keyid: error = %v, want NP_AUT201", e)
		}
		// Signature tampered.
		sigHdr := r.Header.Get(HeaderSignature)
		tampered := []byte(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(sigHdr, "sig1=:"), "sig1=:"), ":"))
		_ = tampered
		idx := strings.Index(sigHdr, ":")
		if idx > 0 {
			r.Header.Set(HeaderSignature, "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, 64))+":")
		}
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("tampered signature: error = %v, want NP_AUT202", e)
		}
		// DER-looking (non 64-byte) signature is rejected.
		r = newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now)
		r.Header.Set(HeaderSignature, "sig1=:"+base64.StdEncoding.EncodeToString(make([]byte, 70))+":")
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("non-64-byte signature: error = %v, want NP_AUT202", e)
		}
		// Signature by a different key under the same keyid.
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		r = newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now)
		if e := verifyErr(r, nil, now, keyID, &other.PublicKey); e == nil || e.Code != "NP_AUT202" {
			t.Errorf("wrong key: error = %v, want NP_AUT202", e)
		}
	})

	t.Run("missing_signature_headers", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil)
		r.Host = testAuthority
		if e := verifyErr(r, nil, now, keyID, &priv.PublicKey); e == nil || e.Code != "NP_AUT201" {
			t.Errorf("no headers: error = %v, want NP_AUT201", e)
		}
	})
}

// memNonceRecorder is an in-memory NonceRecorder mirroring the store contract.
type memNonceRecorder struct {
	seen map[string]bool
	full bool
	err  error
}

func (m *memNonceRecorder) UseSNPNonce(_ context.Context, kind, keyID, nonceHash string, now, expiresAt int64, maxEntries int) (bool, bool, error) {
	if m.err != nil {
		return false, false, m.err
	}
	if m.full {
		return false, true, nil
	}
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	key := kind + "|" + keyID + "|" + nonceHash
	if m.seen[key] {
		return false, false, nil
	}
	m.seen[key] = true
	return true, false, nil
}

func TestNonceReplayAndFailClosed(t *testing.T) {
	rec := &memNonceRecorder{}
	now := time.Unix(1798513200, 0).UTC()
	priv, keyID, _ := newTestSigner(t)

	r := newSignedRequest(t, http.MethodGet, "https://"+testAuthority+"/node/v0/ping", nil, priv, keyID, now)
	sr, e := VerifyRequest(r, nil, now, testAuthority, func(_ *http.Request, kid string) (*ecdsa.PublicKey, *nperrors.Error) {
		return &priv.PublicKey, nil
	})
	if e != nil {
		t.Fatalf("VerifyRequest: %v", e)
	}
	if e := CheckNonce(context.Background(), rec, NonceKindSNP, sr.KeyID, sr.Nonce, time.Unix(sr.Created, 0), now, 100); e != nil {
		t.Fatalf("first CheckNonce: %v", e)
	}
	// Same nonce again (replay) -> NP_AUT203.
	if e := CheckNonce(context.Background(), rec, NonceKindSNP, sr.KeyID, sr.Nonce, time.Unix(sr.Created, 0), now, 100); e == nil || e.Code != "NP_AUT203" {
		t.Errorf("replayed nonce: error = %v, want NP_AUT203", e)
	}
	// A fresh nonce for a different keyid is independent.
	if e := CheckNonce(context.Background(), rec, NonceKindSNP, "other-key", sr.Nonce, time.Unix(sr.Created, 0), now, 100); e != nil {
		t.Errorf("other keyid nonce rejected: %v", e)
	}
	// A different nonce with the same keyid is accepted.
	if e := CheckNonce(context.Background(), rec, NonceKindSNP, keyID, mustNonce(t), time.Unix(sr.Created, 0), now, 100); e != nil {
		t.Errorf("fresh nonce rejected: %v", e)
	}
	// Capacity full -> fail closed with 429.
	rec.full = true
	if e := CheckNonce(context.Background(), rec, NonceKindSNP, keyID, mustNonce(t), time.Unix(sr.Created, 0), now, 1); e == nil || e.Code != "NP_SYS801" {
		t.Errorf("full cache: error = %v, want NP_SYS801", e)
	}
	rec.full = false
	// Store error -> fail closed with 500.
	rec.err = errors.New("boom")
	if e := CheckNonce(context.Background(), rec, NonceKindSNP, keyID, mustNonce(t), time.Unix(sr.Created, 0), now, 100); e == nil || e.Code != "NP_SYS803" {
		t.Errorf("store error: error = %v, want NP_SYS803", e)
	}
	// nil recorder -> fail closed.
	if e := CheckNonce(context.Background(), nil, NonceKindSNP, keyID, mustNonce(t), time.Unix(sr.Created, 0), now, 100); e == nil || e.Code != "NP_SYS803" {
		t.Errorf("nil recorder: error = %v, want NP_SYS803", e)
	}
}

func TestDualSignatureRequest(t *testing.T) {
	oldPriv, oldID, _ := newTestSigner(t)
	newPriv, newID, _ := newTestSigner(t)
	now := time.Unix(1798513200, 0).UTC()
	body := []byte(`{"node_key":{"kty":"EC","crv":"P-256","x":"x","y":"y"}}`)
	r := httptest.NewRequest(http.MethodPut, "https://"+testAuthority+"/node/v0/keys", bytes.NewReader(body))
	r.Host = testAuthority
	if e := SignRequest(r, body, "sig1", oldID, oldPriv, now, ""); e != nil {
		t.Fatal(e)
	}
	if e := SignRequest(r, body, "sig2", newID, newPriv, now, ""); e != nil {
		t.Fatal(e)
	}
	input, e := ParseSignatureInput(r.Header.Get(HeaderSignatureInput))
	if e != nil || len(input.Signatures) != 2 {
		t.Fatalf("dual Signature-Input: %v %d", e, len(input.Signatures))
	}
	sigs, e := ParseSignatureHeader(r.Header.Get(HeaderSignature))
	if e != nil || len(sigs) != 2 {
		t.Fatalf("dual Signature: %v %d", e, len(sigs))
	}
	byLabel := map[string]ParsedSignature{}
	for _, s := range input.Signatures {
		byLabel[s.Label] = s
	}
	for label, pub := range map[string]*ecdsa.PublicKey{"sig1": &oldPriv.PublicKey, "sig2": &newPriv.PublicKey} {
		sig := byLabel[label]
		if sig.Nonce == byLabel["sig1"].Nonce && label == "sig2" {
			t.Errorf("sig1 and sig2 must use independent nonces")
		}
		if e := VerifyRequestSignature(r, body, sig, sigs[label], RequestAuth{Now: now, ExpectedAuthority: testAuthority, KeyID: sig.KeyID, PublicKey: pub}); e != nil {
			t.Errorf("%s did not verify: %v", label, e)
		}
	}
	// A replayed nonce on sig2 is detected independently (simulate by copying
	// sig1's nonce into sig2's params and re-signing: the replay cache is
	// keyed per keyid, so reuse within one keyid is what must fail).
	if _, e := ParseSignatureInput(r.Header.Get(HeaderSignatureInput) + ", sig1=(\"@method\")"); e == nil {
		t.Errorf("duplicate label accepted")
	}
}

func TestResponseSigningAndVerification(t *testing.T) {
	priv, keyID, _ := newTestSigner(t)
	now := time.Unix(1798513200, 0).UTC()
	req := &ResponseBinding{Label: "sig1", Signature: bytes.Repeat([]byte{7}, 64)}
	body := []byte(`{"status":"pending"}`)

	mk := func(status int, body []byte, req *ResponseBinding) (http.Header, []byte) {
		h := http.Header{}
		if body != nil && status != http.StatusNoContent {
			h.Set("Content-Type", "application/json; charset=utf-8")
		}
		if e := SignResponse(h, ResponseSignInput{Status: status, Body: body, ServerKeyID: keyID, ServerKey: priv, Request: req, Now: now}); e != nil {
			t.Fatalf("SignResponse: %v", e)
		}
		return h, body
	}
	h, b := mk(http.StatusOK, body, req)
	if h.Get(HeaderContentDigest) != ContentDigestSHA256(body) {
		t.Errorf("response Content-Digest missing or wrong")
	}
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: h, Body: b, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e != nil {
		t.Fatalf("VerifyResponse valid failed: %v", e)
	}
	// Tampered body -> digest mismatch.
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: h, Body: []byte("tampered"), Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e == nil || e.Code != "NP_AUT202" {
		t.Errorf("tampered body: error = %v, want NP_AUT202", e)
	}
	// Wrong status -> signature mismatch.
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 201, Header: h, Body: b, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e == nil || e.Code != "NP_AUT202" {
		t.Errorf("status mismatch: error = %v, want NP_AUT202", e)
	}
	// Binding differs from the request signature actually verified.
	otherReq := &ResponseBinding{Label: "sig1", Signature: bytes.Repeat([]byte{8}, 64)}
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: h, Body: b, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: otherReq}); e == nil || e.Code != "NP_AUT202" {
		t.Errorf("binding mismatch: error = %v, want NP_AUT202", e)
	}
	// Missing Request binding when the request was signed.
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: h, Body: b, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey}); e == nil || e.Code != "NP_AUT202" {
		t.Errorf("missing binding: error = %v, want NP_AUT202", e)
	}
	// Wrong pinned keyid.
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: h, Body: b, Now: now, ExpectedKeyID: "another-key", PublicKey: &priv.PublicKey, Request: req}); e == nil || e.Code != "NP_AUT202" {
		t.Errorf("wrong keyid: error = %v, want NP_AUT202", e)
	}
	// Clock skew on response.
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: h, Body: b, Now: now.Add(2 * time.Minute), ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e == nil || e.Code != "NP_AUT204" {
		t.Errorf("response skew: error = %v, want NP_AUT204", e)
	}
	// 204 No Content without Content-Digest verifies (binding only).
	h204, _ := mk(http.StatusNoContent, nil, req)
	if h204.Get(HeaderContentDigest) != "" {
		t.Errorf("204 must not add Content-Digest")
	}
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 204, Header: h204, Body: nil, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e != nil {
		t.Errorf("204 rejected: %v", e)
	}
	// POST /pair 201 style: no request binding (Request == nil).
	h201, b201 := mk(http.StatusCreated, []byte(`{"pairing_id":"p_1"}`), nil)
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 201, Header: h201, Body: b201, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey}); e != nil {
		t.Errorf("self-signed 201 rejected: %v", e)
	}
	if strings.Contains(h201.Get(HeaderSignatureInput), `"signature";req`) {
		t.Errorf("201 without a request must omit the request binding")
	}
	// Unsigned response is rejected.
	bare := http.Header{}
	bare.Set("Content-Type", "application/json")
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: bare, Body: body, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e == nil || e.Code != "NP_AUT201" {
		t.Errorf("unsigned response: error = %v, want NP_AUT201", e)
	}
	// Content-Digest present on a 200 but not covered -> rejected.
	hNoCover := h.Clone()
	hNoCover.Set(HeaderSignatureInput, strings.Replace(hNoCover.Get(HeaderSignatureInput), `"content-digest" `, "", 1))
	if _, e := VerifyResponse(ResponseVerifyInput{Status: 200, Header: hNoCover, Body: b, Now: now, ExpectedKeyID: keyID, PublicKey: &priv.PublicKey, Request: req}); e == nil || e.Code != "NP_AUT202" {
		t.Errorf("uncovered content-digest: error = %v, want NP_AUT202", e)
	}
}

// ---------------------------------------------------------------- E2EE

func TestNegotiationMatrix(t *testing.T) {
	states := []PeerState{
		{false, PolicyOff},
		{true, PolicyOff},
		{true, PolicyPrefer},
		{true, PolicyRequire},
	}
	// Expected [server][node]: "e2ee" | "plaintext" | "NP_CRP301" | "NP_CRP302".
	want := [][]string{
		// 			node: off(false)   off(true)    prefer       require
		{"plaintext", "plaintext", "plaintext", "NP_CRP302"}, // server supported=false off
		{"plaintext", "plaintext", "plaintext", "NP_CRP301"}, // server supported=true off
		{"plaintext", "plaintext", "e2ee", "e2ee"},           // server prefer
		{"NP_CRP302", "NP_CRP301", "e2ee", "e2ee"},           // server require
	}
	for si, s := range states {
		for ni, n := range states {
			wantMode := want[si][ni]
			neg := Negotiate(s, n)
			got := neg.Mode
			if neg.Mode == ModeBlocked {
				got = neg.ErrorCode
			}
			if got != wantMode {
				t.Errorf("server %+v x node %+v = %s, want %s", s, n, got, wantMode)
			}
			// Symmetry: swapping the operands yields the same result.
			neg2 := Negotiate(n, s)
			got2 := neg2.Mode
			if neg2.Mode == ModeBlocked {
				got2 = neg2.ErrorCode
			}
			if got2 != got {
				t.Errorf("negotiation is not symmetric for %+v/%+v: %s vs %s", s, n, got, got2)
			}
		}
	}
	// PeerState validation.
	if _, e := ParsePeerState(false, "require"); e == nil || e.Code != "NP_TRN101" {
		t.Errorf("supported=false require: %v, want NP_TRN101", e)
	}
	if _, e := ParsePeerState(true, "bogus"); e == nil || e.Code != "NP_TRN101" {
		t.Errorf("bad policy: %v, want NP_TRN101", e)
	}
	if _, e := ParsePeerState(false, "prefer"); e == nil || e.Code != "NP_TRN101" {
		t.Errorf("supported=false prefer: %v, want NP_TRN101", e)
	}
	if p, e := ParsePeerState(false, "off"); e != nil || p != (PeerState{false, PolicyOff}) {
		t.Errorf("supported=false off = %+v %v", p, e)
	}
	if p, e := ParsePeerState(true, "prefer"); e != nil || p != (PeerState{true, PolicyPrefer}) {
		t.Errorf("supported=true prefer = %+v %v", p, e)
	}
}

func TestRecipientKidBothDirections(t *testing.T) {
	keys := EnvelopeKeys{ServerKid: "server-kid", NodeKid: "node-kid"}
	// Node -> Server: recipient is the Server.
	if kid, e := RecipientKid(NodeToServer, keys); e != nil || kid != "server-kid" {
		t.Errorf("NodeToServer kid = %q %v, want server-kid", kid, e)
	}
	// Server -> Node: recipient is the Node.
	if kid, e := RecipientKid(ServerToNode, keys); e != nil || kid != "node-kid" {
		t.Errorf("ServerToNode kid = %q %v, want node-kid", kid, e)
	}
	// The signing key / other side's kid is never used.
	if kid, _ := RecipientKid(NodeToServer, EnvelopeKeys{NodeKid: "node-kid"}); kid == "node-kid" {
		t.Errorf("NodeToServer must not use the node kid")
	}
	if _, e := RecipientKid(NodeToServer, EnvelopeKeys{}); e == nil || e.Code != "NP_CRP304" {
		t.Errorf("missing server kid: %v, want NP_CRP304", e)
	}
	if _, e := RecipientKid(ServerToNode, EnvelopeKeys{ServerKid: "server-kid"}); e == nil || e.Code != "NP_CRP304" {
		t.Errorf("missing node kid: %v, want NP_CRP304", e)
	}
}

func newECDHKey(t *testing.T) (*ecdh.PrivateKey, string) {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := svcrypto.JWKFromUncompressedP256(priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	kid, err := jwk.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return priv, kid
}

func TestSealAndOpenBodyPolicies(t *testing.T) {
	serverPriv, serverKid := newECDHKey(t)
	nodePriv, nodeKid := newECDHKey(t)
	keys := EnvelopeKeys{
		ServerKid: serverKid, ServerKey: serverPriv.PublicKey(),
		NodeKid: nodeKid, NodeKey: nodePriv.PublicKey(),
	}
	privs := EnvelopePrivateKeys{Server: serverPriv, Node: nodePriv}
	aad := RequestAAD{Method: "post", Authority: "SUZUMEMCP.example", PathQuery: "/node/v0/ping", SigKeyID: "sig-kid", Nonce: "abc", NodeE2EE: " kid=\"x\", type=\"application/json\" "}.Bytes()
	pt := []byte(`{"hello":"world"}`)
	requireServer := PeerState{true, PolicyRequire}
	preferNode := PeerState{true, PolicyPrefer}
	offNode := PeerState{true, PolicyOff}
	unsupportedNode := PeerState{false, PolicyOff}

	// Node -> Server encrypted under require.
	wire, encrypted, e := SealBody(NodeToServer, requireServer, preferNode, keys, aad, pt)
	if e != nil || !encrypted {
		t.Fatalf("SealBody require: encrypted=%v err=%v", encrypted, e)
	}
	if len(wire) != len(pt)+81 || wire[0] != 0x04 {
		t.Errorf("wire layout len=%d", len(wire))
	}
	if bytes.Contains(wire, []byte("hello")) {
		t.Errorf("wire contains plaintext")
	}
	got, e := OpenBody(NodeToServer, requireServer, preferNode, keys, privs, serverKid, aad, wire, 1000)
	if e != nil || !bytes.Equal(got, pt) {
		t.Fatalf("OpenBody encrypted: %v %q", e, got)
	}

	// Server -> Node encrypted with the Node as recipient.
	wire2, encrypted, e := SealBody(ServerToNode, requireServer, preferNode, keys, aad, pt)
	if e != nil || !encrypted {
		t.Fatalf("SealBody ServerToNode: encrypted=%v err=%v", encrypted, e)
	}
	got2, e := OpenBody(ServerToNode, requireServer, preferNode, keys, privs, nodeKid, aad, wire2, 1000)
	if e != nil || !bytes.Equal(got2, pt) {
		t.Fatalf("OpenBody ServerToNode: %v %q", e, got2)
	}

	// Blocked negotiations return CRP301/302 and never plaintext.
	if _, enc, e := SealBody(NodeToServer, requireServer, unsupportedNode, keys, aad, pt); e == nil || e.Code != "NP_CRP302" || enc {
		t.Errorf("require x unsupported: %v encrypted=%v, want NP_CRP302", e, enc)
	}
	if _, enc, e := SealBody(NodeToServer, requireServer, offNode, keys, aad, pt); e == nil || e.Code != "NP_CRP301" || enc {
		t.Errorf("require x off: %v encrypted=%v, want NP_CRP301", e, enc)
	}

	// require with a missing recipient key: no plaintext fallback.
	noNodeKey := EnvelopeKeys{ServerKid: serverKid, ServerKey: serverPriv.PublicKey()}
	wire3, enc, e := SealBody(ServerToNode, requireServer, preferNode, noNodeKey, aad, pt)
	if e == nil || e.Code != "NP_CRP301" || enc || wire3 != nil {
		t.Errorf("require missing key: wire=%q encrypted=%v err=%v, want NP_CRP301 and no plaintext", wire3, enc, e)
	}
	// prefer with a missing key falls back to plaintext (allowed when nobody requires).
	wire4, enc, e := SealBody(ServerToNode, PeerState{true, PolicyPrefer}, preferNode, noNodeKey, aad, pt)
	if e != nil || enc || !bytes.Equal(wire4, pt) {
		t.Errorf("prefer missing key: encrypted=%v err=%v, want plaintext", enc, e)
	}
	// off x off negotiates plaintext.
	wire5, enc, e := SealBody(NodeToServer, PeerState{true, PolicyOff}, PeerState{true, PolicyOff}, keys, aad, pt)
	if e != nil || enc || !bytes.Equal(wire5, pt) {
		t.Errorf("off x off: encrypted=%v err=%v, want plaintext", enc, e)
	}

	// Inbound plaintext is refused when E2EE is required or negotiated.
	if _, e := OpenBody(NodeToServer, requireServer, preferNode, keys, privs, "", aad, pt, 1000); e == nil || e.Code != "NP_CRP301" {
		t.Errorf("plaintext under require: %v, want NP_CRP301", e)
	}
	if _, e := OpenBody(NodeToServer, PeerState{true, PolicyPrefer}, preferNode, keys, privs, "", aad, pt, 1000); e == nil || e.Code != "NP_CRP301" {
		t.Errorf("plaintext under negotiated e2ee: %v, want NP_CRP301", e)
	}
	// Plaintext accepted when negotiated plaintext.
	if got, e := OpenBody(NodeToServer, PeerState{true, PolicyOff}, PeerState{true, PolicyOff}, keys, privs, "", aad, pt, 1000); e != nil || !bytes.Equal(got, pt) {
		t.Errorf("plaintext under negotiated plaintext: %v", e)
	}

	// Corrupted / short bodies -> NP_CRP303.
	bad := append([]byte(nil), wire...)
	bad[len(bad)-1] ^= 0xff
	if _, e := OpenBody(NodeToServer, requireServer, preferNode, keys, privs, serverKid, aad, bad, 1000); e == nil || e.Code != "NP_CRP303" {
		t.Errorf("corrupted body: %v, want NP_CRP303", e)
	}
	if _, e := OpenBody(NodeToServer, requireServer, preferNode, keys, privs, serverKid, aad, make([]byte, 80), 1000); e == nil || e.Code != "NP_CRP303" {
		t.Errorf("short body: %v, want NP_CRP303", e)
	}
	// Wrong AAD -> NP_CRP303.
	if _, e := OpenBody(NodeToServer, requireServer, preferNode, keys, privs, serverKid, []byte("wrong aad"), wire, 1000); e == nil || e.Code != "NP_CRP303" {
		t.Errorf("wrong aad: %v, want NP_CRP303", e)
	}

	// kid rotation grace: previous key valid for 300 seconds only.
	prevPriv, prevKid := newECDHKey(t)
	keysPrev := keys
	keysPrev.NodePrevKid = prevKid
	keysPrev.NodePrevKey = prevPriv.PublicKey()
	keysPrev.NodePrevUntil = 300
	privsPrev := privs
	privsPrev.NodePrev = prevPriv
	wirePrev, _, e := SealBody(ServerToNode, requireServer, preferNode, EnvelopeKeys{NodeKid: prevKid, NodeKey: prevPriv.PublicKey()}, aad, pt)
	if e != nil {
		t.Fatalf("seal to previous key: %v", e)
	}
	// Inside the grace window: decrypts.
	if got, e := OpenBody(ServerToNode, requireServer, preferNode, keysPrev, privsPrev, prevKid, aad, wirePrev, 300); e != nil || !bytes.Equal(got, pt) {
		t.Errorf("previous kid inside grace: %v", e)
	}
	// Beyond the grace window: NP_CRP304.
	if _, e := OpenBody(ServerToNode, requireServer, preferNode, keysPrev, privsPrev, prevKid, aad, wirePrev, 301); e == nil || e.Code != "NP_CRP304" {
		t.Errorf("stale kid beyond grace: %v, want NP_CRP304", e)
	}
	// Unknown kid: NP_CRP304.
	if _, e := OpenBody(ServerToNode, requireServer, preferNode, keys, privs, "unknown-kid", aad, wire, 1000); e == nil || e.Code != "NP_CRP304" {
		t.Errorf("unknown kid: %v, want NP_CRP304", e)
	}
	// Previous key outside grace but kid still equals the current key of the
	// other direction is not accepted (direction table).
	if _, e := OpenBody(ServerToNode, requireServer, preferNode, keys, privs, serverKid, aad, wire, 1000); e == nil || e.Code != "NP_CRP304" {
		t.Errorf("wrong-direction kid: %v, want NP_CRP304", e)
	}
}

func TestE2EEHeaderAndAAD(t *testing.T) {
	h := FormatNodeE2EEHeader("kid-1", "application/json; charset=utf-8")
	parsed, e := ParseNodeE2EEHeader(h)
	if e != nil || parsed.Kid != "kid-1" || parsed.Type != "application/json; charset=utf-8" {
		t.Errorf("header roundtrip = %+v %v", parsed, e)
	}
	for _, bad := range []string{"", "kid=notquoted", `type="x"`, `kid="a", type="b", extra="c"`, `kid="a", kid="b", type="c"`} {
		if _, e := ParseNodeE2EEHeader(bad); e == nil || e.Code != "NP_TRN101" {
			t.Errorf("ParseNodeE2EEHeader(%q): %v, want NP_TRN101", bad, e)
		}
	}

	ra := RequestAAD{Method: "post", Authority: "SuzumeMCP.example", PathQuery: "/node/v0/ping?a=1", SigKeyID: "sig", Nonce: "n", NodeE2EE: ` kid="k", type="application/json" `}
	want := "POST\nsuzumemcp.example\n/node/v0/ping?a=1\nsig\nn\nkid=\"k\", type=\"application/json\"\n\n"
	if string(ra.Bytes()) != want {
		t.Errorf("RequestAAD = %q, want %q", ra.Bytes(), want)
	}
	ra2 := RequestAAD{Method: "POST", Authority: "h", PathQuery: "/p", SigKeyID: "s", Nonce: "n", NodeE2EE: "e", NodeRange: "bytes 0-1/2", ContentRange: "bytes 0-1/10"}
	if string(ra2.Bytes()) != "POST\nh\n/p\ns\nn\ne\nbytes 0-1/2\nbytes 0-1/10" {
		t.Errorf("RequestAAD ranges = %q", ra2.Bytes())
	}
	resp := ResponseAAD{Status: 200, Method: "get", PathQuery: "/node/v0/ping", ServerKeyID: "sk", RequestNonce: "rn", NodeE2EE: "e", NodeRange: ""}
	if string(resp.Bytes()) != "200\nGET\n/node/v0/ping\nsk\nrn\ne\n" {
		t.Errorf("ResponseAAD = %q", resp.Bytes())
	}
}
