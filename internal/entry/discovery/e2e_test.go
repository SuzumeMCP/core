package discovery

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestEndToEndOverRealHTTPServer drives the discovery surface through a real
// net/http server concurrently, confirming over-the-wire headers, bodies and
// the cached middleware chain under parallel requests.
func TestEndToEndOverRealHTTPServer(t *testing.T) {
	rt := newTestRouter(t, Options{Config: configWith(t, map[string]string{"public_url": "https://suzumemcp.example"})})
	srv := httptest.NewServer(rt)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v0/meta")
	if err != nil {
		t.Fatalf("GET meta: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("meta status = %d", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("meta security headers = %v", resp.Header)
	}
	if resp.Header.Get("X-Request-ID") == "" {
		t.Fatalf("meta response lacks X-Request-ID")
	}
	var meta map[string]any
	if err := json.Unmarshal(body, &meta); err != nil {
		t.Fatalf("meta body: %v", err)
	}
	if meta["api_version"] != "2026-12-31" {
		t.Fatalf("api_version = %v", meta["api_version"])
	}

	// 404 over the wire is a JSON catalog error.
	resp404, err := http.Get(srv.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	b404, _ := io.ReadAll(resp404.Body)
	resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound || !bytes.Contains(b404, []byte(`"code":"SV_REQ301"`)) {
		t.Fatalf("jwks over the wire: %d %s", resp404.StatusCode, b404)
	}

	// Parallel requests across routes (exercises the cached chain and the
	// lifecycle registry under the race detector).
	paths := []string{
		"/.well-known/suzume-mcp", "/.well-known/suzume-node", "/.well-known/oauth-authorization-server",
		"/.well-known/oauth-protected-resource/mcp", "/profiles/mcp/profile.json",
		"/profiles/board/errors.json", "/errors/np.json", "/api/v0/meta",
	}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for _, p := range paths {
				r, err := http.Get(srv.URL + p)
				if err != nil {
					errs <- p + ": " + err.Error()
					continue
				}
				_, _ = io.Copy(io.Discard, r.Body)
				r.Body.Close()
				if r.StatusCode != http.StatusOK {
					errs <- p + ": status " + r.Status
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}

	// The profile manifest over the wire is the embedded golden bytes.
	respM, err := http.Get(srv.URL + "/profiles/console/profile.json")
	if err != nil {
		t.Fatalf("GET manifest: %v", err)
	}
	bm, _ := io.ReadAll(respM.Body)
	respM.Body.Close()
	golden, ok := ManifestJSON("console")
	if !ok {
		t.Fatalf("ManifestJSON(console) missing")
	}
	if !bytes.Equal(bm, golden) {
		t.Fatalf("manifest over the wire differs from the embedded golden bytes")
	}
}
