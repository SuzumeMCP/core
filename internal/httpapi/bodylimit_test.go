package httpapi

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/config"
)

// decodeSNPError returns error.code of an SNP v0.2.0 §11 error envelope and
// asserts the envelope carries the required name and retryable members with a
// bare SNP code (no NP_ prefix).
func decodeSNPError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	body := decodeError(t, rec)
	env, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("body = %v, want the SNP §11 error envelope", body)
	}
	code, _ := env["code"].(string)
	if code == "" || strings.HasPrefix(code, "NP_") {
		t.Fatalf("error.code = %q, want a bare SNP code", code)
	}
	if name, _ := env["name"].(string); name == "" {
		t.Fatalf("error.name missing: %v", env)
	}
	if _, ok := env["retryable"].(bool); !ok {
		t.Fatalf("error.retryable missing or not bool: %v", env)
	}
	return code
}

func TestBodyLimitForPath(t *testing.T) {
	const def int64 = config.DefaultPreSignatureBodyMaxBytes
	cases := []struct {
		path      string
		limit     int64
		code      string
		streaming bool
	}{
		{"/.well-known/suzume-mcp", def, "SV_REQ501", false},
		{"/api/v0/meta", def, "SV_REQ501", false},
		{"/console/v0/auth/login", def, "SV_REQ501", false},
		{"/mcp", def, "SV_REQ501", false},
		{"/node/v0/pair", NodePairBodyMaxBytes, "NP_TRN103", false},
		{"/node/v0/pair/abc/reveal", NodePairBodyMaxBytes, "NP_TRN103", false},
		{"/node/v0/heartbeat", def, "NP_TRN103", false},
		{"/node/v0/jobs/job_1/content", 0, "", true},
		{"/node/v0/jobs/job_1/live", 0, "", true},
		{"/api/v0/uploads/upl_1/parts/2", 0, "", true},
		{"/api/v0/uploads", def, "SV_REQ501", false},
	}
	for _, tc := range cases {
		limit, code, streaming := BodyLimitForPath(tc.path, def)
		if limit != tc.limit || code != tc.code || streaming != tc.streaming {
			t.Errorf("BodyLimitForPath(%q) = (%d, %q, %v), want (%d, %q, %v)",
				tc.path, limit, code, streaming, tc.limit, tc.code, tc.streaming)
		}
	}
	// A pairing route never becomes looser than 4 KiB even when the configured
	// default is smaller.
	if limit, _, _ := BodyLimitForPath("/node/v0/pair", 1024); limit != 1024 {
		t.Errorf("pair limit with smaller default = %d, want 1024", limit)
	}
}

func TestPreSignatureBodyLimitRejectsDeclaredOversize(t *testing.T) {
	rt := newPlainRouter()
	called := false
	ok := func(w http.ResponseWriter, r *http.Request) {
		called = true
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
	rt.HandleFunc(http.MethodPost, "/api/v0/thing", ok)
	rt.HandleFunc(http.MethodPost, "/node/v0/pair", ok)
	rt.HandleFunc(http.MethodPost, "/node/v0/heartbeat", ok)

	// Exactly at the limit is accepted.
	body := bytes.Repeat([]byte("a"), int(config.DefaultPreSignatureBodyMaxBytes))
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v0/thing", bytes.NewReader(body)))
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("at-limit request: status = %d called = %v, want 200/true", rec.Code, called)
	}

	// One byte over the 64 KiB pre-signature limit: 413 SV_REQ501, handler not reached.
	called = false
	big := bytes.Repeat([]byte("a"), int(config.DefaultPreSignatureBodyMaxBytes)+1)
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v0/thing", bytes.NewReader(big)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-limit status = %d, want 413", rec.Code)
	}
	if called {
		t.Fatalf("handler ran despite oversize body")
	}
	if body := decodeError(t, rec); body["code"] != "SV_REQ501" || body["name"] != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("body = %v, want SV_REQ501 PAYLOAD_TOO_LARGE", body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("413 response lacks baseline security headers: %v", rec.Header())
	}

	// /node/v0/pair: stricter 4 KiB limit, answered at the /node/v0 boundary
	// with the SNP v0.2.0 §11 error envelope (bare TRN103, no NP_ prefix).
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/node/v0/pair", bytes.NewReader(make([]byte, NodePairBodyMaxBytes+1))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("pair over-limit status = %d, want 413", rec.Code)
	}
	if body := decodeError(t, rec); body["code"] != nil {
		t.Fatalf("pair body = %v, want the SNP §11 envelope (no flat code)", body)
	}
	if code := decodeSNPError(t, rec); code != "TRN103" {
		t.Fatalf("pair SNP error code = %q, want TRN103", code)
	}
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/node/v0/pair", bytes.NewReader(make([]byte, NodePairBodyMaxBytes))))
	if rec.Code != http.StatusOK {
		t.Fatalf("pair at-limit status = %d, want 200", rec.Code)
	}

	// Other /node/v0 routes answer TRN103 at the general pre-signature limit.
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/node/v0/heartbeat", bytes.NewReader(big)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("node over-limit status = %d, want 413", rec.Code)
	}
	if code := decodeSNPError(t, rec); code != "TRN103" {
		t.Fatalf("node SNP error code = %q, want TRN103", code)
	}
}

func TestPreSignatureBodyLimitWrapsUnknownLengthBody(t *testing.T) {
	rt := newPlainRouter()
	var readErr error
	rt.HandleFunc(http.MethodPost, "/api/v0/stream", func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
		if IsBodyTooLarge(readErr) {
			WriteCode(w, "SV_REQ501")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": readErr == nil})
	})
	// ContentLength -1 models a chunked body whose length is not declared up front.
	req := httptest.NewRequest(http.MethodPost, "/api/v0/stream", io.NopCloser(bytes.NewReader(make([]byte, config.DefaultPreSignatureBodyMaxBytes+10))))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize status = %d, want 413", rec.Code)
	}
	if !IsBodyTooLarge(readErr) {
		t.Fatalf("read error = %v, want *http.MaxBytesError", readErr)
	}
	if body := decodeError(t, rec); body["code"] != "SV_REQ501" {
		t.Fatalf("body = %v, want SV_REQ501", body)
	}
}

func TestStreamingRoutesBypassPreSignatureLimit(t *testing.T) {
	rt := newPlainRouter()
	var lengths []int64
	h := func(w http.ResponseWriter, r *http.Request) {
		lengths = append(lengths, r.ContentLength)
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
	rt.HandleFunc(http.MethodPut, "/node/v0/jobs/{id}/content", h)
	rt.HandleFunc(http.MethodPost, "/node/v0/jobs/{id}/live", h)
	rt.HandleFunc(http.MethodPut, "/api/v0/uploads/{id}/parts/{part}", h)

	huge := int64(1 << 30)
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/node/v0/jobs/job_1/content"},
		{http.MethodPost, "/node/v0/jobs/job_1/live"},
		{http.MethodPut, "/api/v0/uploads/upl_1/parts/1"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("x"))
		req.ContentLength = huge
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: status = %d, want 200 (streaming route)", tc.method, tc.path, rec.Code)
		}
	}
	if len(lengths) != 3 || lengths[0] != huge {
		t.Fatalf("streaming handlers saw lengths %v, want huge Content-Length untouched", lengths)
	}
}
