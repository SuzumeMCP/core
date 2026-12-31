package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityHeadersDefaultAndConsole(t *testing.T) {
	rt := newPlainRouter()
	h := func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
	rt.HandleFunc(http.MethodGet, "/.well-known/suzume-mcp", h)
	rt.HandleFunc(http.MethodGet, "/api/v0/meta", h)
	rt.HandleFunc(http.MethodGet, "/console/v0/auth/me", h)

	// Discovery/default policy.
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/suzume-mcp", nil))
	want := map[string]string{
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("well-known %s = %q, want %q", k, got, v)
		}
	}
	if rec.Header().Get("Permissions-Policy") != "" {
		t.Errorf("default policy unexpectedly sets Permissions-Policy")
	}

	// API Profile uses the same default policy.
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/meta", nil))
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("api profile headers = %v", rec.Header())
	}

	// Console Profile gets the tightened browser-facing policy.
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/console/v0/auth/me", nil))
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("console Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") || !strings.Contains(got, "default-src 'self'") {
		t.Errorf("console CSP = %q", got)
	}
	if got := rec.Header().Get("Permissions-Policy"); got == "" {
		t.Errorf("console Permissions-Policy missing")
	}
	if got := rec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Errorf("console COOP = %q", got)
	}
}

func TestSecurityHeadersApplyToErrorsAndCanBeOverridden(t *testing.T) {
	rt := newPlainRouter()
	rt.HandleFunc(http.MethodGet, "/api/v0/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
	})
	// 404 keeps the security headers (middleware runs before the mux).
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("404 response lost security headers: %v", rec.Header())
	}
	// A handler may override a header after the middleware set it.
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/sse", nil))
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("handler override lost: Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("other security headers must still be present")
	}
}

func TestPanicRecoverReturns500SVSystem902WithoutSecrets(t *testing.T) {
	var logBuf bytes.Buffer
	rt := NewRouter(Options{Logger: newTestLogger(&logBuf)})
	const secret = "super-secret-token-1234567890"
	rt.HandleFunc(http.MethodGet, "/api/v0/boom", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Partial", "leak")
		panic("panic value with " + secret)
	})
	rt.HandleFunc(http.MethodGet, "/api/v0/fine", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/boom", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if rec.Header().Get("X-Partial") != "" {
		t.Fatalf("partial header survived the panic recovery")
	}
	if rid := rec.Header().Get(HeaderRequestID); rid == "" {
		t.Fatalf("500 response lost its X-Request-ID")
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("500 response Cache-Control = %q, want no-store", cc)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body not JSON: %v: %q", err, rec.Body.String())
	}
	if body["code"] != "SV_SYS902" || body["name"] != "INTERNAL_ERROR" || body["http_status"] != float64(500) {
		t.Fatalf("body = %v, want SV_SYS902 INTERNAL_ERROR 500", body)
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("panic value leaked into the response body: %s", rec.Body.String())
	}
	if strings.Contains(logBuf.String(), secret) {
		t.Fatalf("panic value leaked into the log: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "panic recovered") {
		t.Fatalf("panic was not logged: %s", logBuf.String())
	}

	// The router keeps serving after a panic.
	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/fine", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("router unhealthy after panic: status = %d", rec.Code)
	}
}

func TestPanicRecoverAfterHeadersWrittenDoesNotRewrite(t *testing.T) {
	rt := NewRouter(Options{Logger: newTestLogger(&bytes.Buffer{})})
	rt.HandleFunc(http.MethodGet, "/api/v0/partial", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("partial"))
		panic("late panic")
	})
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v0/partial", nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want the already-written 202", rec.Code)
	}
	if rec.Body.String() != "partial" {
		t.Fatalf("body = %q, want partial", rec.Body.String())
	}
}
