package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/config"
)

// newPlainRouter builds a router with the default options and no registered
// routes; tests add their own.
func newPlainRouter() *Router { return NewRouter(Options{}) }

// decodeError decodes the catalog error object of an HTTP error response.
func decodeError(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not JSON: %v: %q", err, rec.Body.String())
	}
	return body
}

func TestRouterStaticPriorityOverWildcard(t *testing.T) {
	rt := newPlainRouter()
	rt.HandleFunc(http.MethodGet, "/profiles/{id}/profile.json", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"kind": "wildcard", "id": r.PathValue("id")})
	})
	rt.HandleFunc(http.MethodGet, "/profiles/mcp/profile.json", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"kind": "static"})
	})

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/profiles/mcp/profile.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["kind"] != "static" {
		t.Fatalf("static path did not win over wildcard: %v", got)
	}

	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/profiles/api/profile.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got = map[string]string{}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["kind"] != "wildcard" || got["id"] != "api" {
		t.Fatalf("wildcard route mismatch: %v", got)
	}
}

func TestRouterUnknownPathIs404SVReq301(t *testing.T) {
	rt := newPlainRouter()
	rt.HandleFunc(http.MethodGet, "/.well-known/suzume-mcp", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	for _, path := range []string{"/.well-known/jwks.json", "/nope", "/profiles/mcp", "/.well-known/suzume-mcp/extra"} {
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
		body := decodeError(t, rec)
		if body["code"] != "SV_REQ301" || body["name"] != "NOT_FOUND" {
			t.Fatalf("%s: body = %v, want SV_REQ301 NOT_FOUND", path, body)
		}
		if body["http_status"] != float64(404) {
			t.Fatalf("%s: http_status = %v", path, body["http_status"])
		}
	}
}

func TestRouterMethodNotAllowedIs405SVReq302WithAllow(t *testing.T) {
	rt := newPlainRouter()
	rt.HandleFunc(http.MethodGet, "/.well-known/suzume-mcp", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	rt.HandleFunc(http.MethodPost, "/api/v0/meta", func(w http.ResponseWriter, r *http.Request) {})
	rt.HandleFunc(http.MethodPut, "/api/v0/meta", func(w http.ResponseWriter, r *http.Request) {})

	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/.well-known/suzume-mcp", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	body := decodeError(t, rec)
	if body["code"] != "SV_REQ302" || body["name"] != "METHOD_NOT_ALLOWED" {
		t.Fatalf("body = %v, want SV_REQ302", body)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("Allow = %q, want %q", allow, "GET, HEAD")
	}

	rec = httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v0/meta", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /api/v0/meta status = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "POST, PUT" {
		t.Fatalf("Allow = %q, want %q", allow, "POST, PUT")
	}
}

func TestRouterHeadFallsBackToGet(t *testing.T) {
	rt := newPlainRouter()
	rt.HandleFunc(http.MethodGet, "/.well-known/suzume-mcp", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"schema": "suzumemcp.well-known/0.1"})
	})
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/.well-known/suzume-mcp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", rec.Code)
	}
}

func TestWriteJSONIsCompactWithoutHTMLEscaping(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteJSON(rec, http.StatusOK, map[string]string{"url": "https://a.example/?x=1&y=2"})
	if got := rec.Body.String(); got != "{\"url\":\"https://a.example/?x=1&y=2\"}\n" {
		t.Fatalf("body = %q", got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != ContentTypeJSON {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestRequestIDHeaderAndContext(t *testing.T) {
	var logBuf bytes.Buffer
	logger := newTestLogger(&logBuf)
	rt := NewRouter(Options{Config: config.Default(), Logger: logger})
	var seen string
	rt.HandleFunc(http.MethodGet, "/probe", func(w http.ResponseWriter, r *http.Request) {
		seen = RequestID(r.Context())
		WriteJSON(w, http.StatusOK, map[string]string{"id": seen})
	})

	req := httptest.NewRequest(http.MethodGet, "/probe?code=12345678&access_token=supersecret", nil)
	req.Header.Set("X-Request-ID", "client-supplied-id")
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)

	id := rec.Header().Get(HeaderRequestID)
	if id == "" || !strings.HasPrefix(id, "req_") {
		t.Fatalf("X-Request-ID = %q, want generated req_ id", id)
	}
	if id != seen {
		t.Fatalf("context request id %q != header %q", seen, id)
	}
	if id == "client-supplied-id" {
		t.Fatalf("inbound X-Request-ID must not be echoed")
	}

	logs := logBuf.String()
	if !strings.Contains(logs, id) {
		t.Fatalf("access log lacks the request id: %s", logs)
	}
	if !strings.Contains(logs, "/probe") {
		t.Fatalf("access log lacks the path: %s", logs)
	}
	// The access log never includes the query string, which can carry OAuth
	// codes and tokens.
	for _, secret := range []string{"12345678", "supersecret", "code=", "access_token="} {
		if strings.Contains(logs, secret) {
			t.Fatalf("access log leaked query data %q: %s", secret, logs)
		}
	}

	// A second request gets a fresh id.
	rec2 := httptest.NewRecorder()
	rt.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/probe", nil))
	if rec2.Header().Get(HeaderRequestID) == id {
		t.Fatalf("request ids are not unique")
	}
}

func TestTrustedProxyIP(t *testing.T) {
	// Default config trusts no proxy: X-Forwarded-For is ignored.
	rt := newPlainRouter()
	var got string
	rt.HandleFunc(http.MethodGet, "/ip", func(w http.ResponseWriter, r *http.Request) {
		got = ClientIP(r.Context()).String()
		WriteJSON(w, http.StatusOK, map[string]string{"ip": got})
	})
	req := httptest.NewRequest(http.MethodGet, "/ip", nil)
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("CF-Connecting-IP", "198.51.100.2")
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, req)
	if got != "203.0.113.7" {
		t.Fatalf("untrusted config: client ip = %q, want peer 203.0.113.7", got)
	}

	// With the peer inside trusted_proxies the forwarding header is adopted.
	cfg, err := config.Load(config.Options{
		LookupEnv: func(string) (string, bool) { return "", false },
		Flags:     map[string]string{"trusted_proxies": "10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	rt2 := NewRouter(Options{Config: cfg})
	var got2 string
	rt2.HandleFunc(http.MethodGet, "/ip", func(w http.ResponseWriter, r *http.Request) {
		got2 = ClientIP(r.Context()).String()
		WriteJSON(w, http.StatusOK, map[string]string{"ip": got2})
	})
	req2 := httptest.NewRequest(http.MethodGet, "/ip", nil)
	req2.RemoteAddr = "10.1.2.3:5555"
	req2.Header.Set("X-Forwarded-For", "198.51.100.9, 10.1.2.3")
	rec2 := httptest.NewRecorder()
	rt2.ServeHTTP(rec2, req2)
	if got2 != "198.51.100.9" {
		t.Fatalf("trusted config: client ip = %q, want 198.51.100.9", got2)
	}
}
