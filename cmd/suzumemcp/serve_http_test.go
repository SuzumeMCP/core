package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// httpErrorCode extracts the flat catalog "code" field of a JSON error body.
func httpErrorCode(t *testing.T, body []byte) string {
	t.Helper()
	var m struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("error body is not JSON: %s", body)
	}
	return m.Code
}

// startReadyServe runs the real serve command through runCommand and waits
// until both the Console socket and the TCP HTTP listener are accepting.
func startReadyServe(t *testing.T, args []string) (ready serveReady, stop func() (int, string, string)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan serveReady, 1)
	done := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- runCommand(ctx, args, &stdout, &stderr, func(r serveReady) { readyCh <- r })
	}()
	select {
	case ready = <-readyCh:
	case code := <-done:
		cancel()
		t.Fatalf("serve exited %d before listening: stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatal("serve did not become ready")
	}
	finished := false
	stop = func() (int, string, string) {
		t.Helper()
		if !finished {
			cancel()
			select {
			case code := <-done:
				finished = true
				return code, stdout.String(), stderr.String()
			case <-time.After(20 * time.Second):
				t.Fatal("serve did not stop after context cancel")
			}
		}
		return 0, stdout.String(), stderr.String()
	}
	t.Cleanup(func() {
		if !finished {
			cancel()
			select {
			case <-done:
				finished = true
			case <-time.After(20 * time.Second):
			}
		}
	})
	return ready, stop
}

// TestServeHTTPAllEntriesOverOneRouter is the PR-E1 end-to-end check: after
// `init`, the real `serve` command listens with one httpapi.Router carrying the
// §1.6 middleware chain and all nine entry surfaces, reached over real HTTP on
// the ephemeral loopback port, and stops cleanly on context cancellation.
func TestServeHTTPAllEntriesOverOneRouter(t *testing.T) {
	env := newCLIEnv(t)
	if code, _, stderr := env.init(t); code != 0 {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	ready, stop := startReadyServe(t, env.args("serve"))
	if ready.TLS {
		t.Fatalf("default [server] listen must be plaintext, got TLS: %+v", ready)
	}
	if ready.ConsoleSocket != env.socketPath {
		t.Errorf("console socket = %q, want %q", ready.ConsoleSocket, env.socketPath)
	}
	base := "http://" + ready.HTTPAddr
	client := &http.Client{Timeout: 10 * time.Second}

	do := func(method, path, contentType, body string, header map[string]string) (*http.Response, []byte) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, base+path, rd)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s %s: read body: %v", method, path, err)
		}
		return resp, b
	}

	// 1. discovery: GET /.well-known/suzume-mcp and GET /api/v0/meta.
	t.Run("discovery", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/.well-known/suzume-mcp", "", "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /.well-known/suzume-mcp = %d %s", resp.StatusCode, body)
		}
		var wellKnown struct {
			Schema   string `json:"schema"`
			Profiles []struct {
				ID      string `json:"id"`
				Enabled bool   `json:"enabled"`
			} `json:"profiles"`
		}
		if err := json.Unmarshal(body, &wellKnown); err != nil {
			t.Fatalf("well-known body: %v", err)
		}
		if len(wellKnown.Profiles) != 4 {
			t.Errorf("well-known profiles = %d, want 4: %s", len(wellKnown.Profiles), body)
		}
		for _, p := range wellKnown.Profiles {
			if !p.Enabled {
				t.Errorf("standard profile %s reported disabled", p.ID)
			}
		}

		resp, body = do(http.MethodGet, "/api/v0/meta", "", "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v0/meta = %d %s", resp.StatusCode, body)
		}
		var meta struct {
			APIVersion string `json:"api_version"`
		}
		if err := json.Unmarshal(body, &meta); err != nil || meta.APIVersion == "" {
			t.Errorf("meta body = %s (%v)", body, err)
		}
		// Middleware chain: security headers and request id are present.
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Request-ID") == "" {
			t.Errorf("discovery response headers = %v, want nosniff + X-Request-ID", resp.Header)
		}
	})

	// 2. discovery: GET /.well-known/suzume-node carries the SNP v0.2.0 §3
	// discovery_response fields (protocol.json) with the signed bundle pointer
	// (SNP v0.2.0 official release asset) and the disabled[] kill switch list
	// as disabled_entry objects.
	t.Run("suzume-node signed bundle", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/.well-known/suzume-node", "", "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /.well-known/suzume-node = %d %s", resp.StatusCode, body)
		}
		var doc struct {
			ProtocolVersions []string         `json:"protocol_versions"`
			BaseURL          string           `json:"base_url"`
			Pairing          string           `json:"pairing"`
			Transports       []string         `json:"transports"`
			SigAlgs          []string         `json:"sig_algs"`
			E2EESuites       []string         `json:"e2ee_suites"`
			SignedBundle     map[string]any   `json:"signed_bundle"`
			Disabled         []map[string]any `json:"disabled"`
			Limits           map[string]any   `json:"limits"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("suzume-node body: %v", err)
		}
		if len(doc.ProtocolVersions) == 0 || doc.ProtocolVersions[0] != "0.2" {
			t.Errorf("protocol_versions = %v, want [\"0.2\"]", doc.ProtocolVersions)
		}
		if !strings.HasSuffix(doc.BaseURL, "/node/v0") {
			t.Errorf("base_url = %q, want a .../node/v0 base URL", doc.BaseURL)
		}
		if doc.Pairing != "approval" && doc.Pairing != "closed" {
			t.Errorf("pairing = %q, want approval or closed", doc.Pairing)
		}
		if len(doc.Transports) == 0 || len(doc.SigAlgs) == 0 || len(doc.E2EESuites) == 0 {
			t.Errorf("transports/sig_algs/e2ee_suites = %v / %v / %v", doc.Transports, doc.SigAlgs, doc.E2EESuites)
		}
		for _, key := range []string{"json_max_bytes", "content_max_bytes", "chunk_max_bytes", "frame_max_bytes"} {
			if _, ok := doc.Limits[key]; !ok {
				t.Errorf("limits.%s missing: %v", key, doc.Limits)
			}
		}
		if doc.SignedBundle == nil {
			t.Fatalf("signed_bundle is absent: %s", body)
		}
		for _, key := range []string{"url", "sha256", "sig_url", "key_id"} {
			if v, _ := doc.SignedBundle[key].(string); v == "" {
				t.Errorf("signed_bundle.%s missing or empty: %v", key, doc.SignedBundle)
			}
		}
		if doc.Disabled == nil {
			t.Errorf("disabled must be an array (empty when nothing is killed): %s", body)
		}
	})

	// 3. console: unauthenticated credentials listing is refused by the
	// Console session layer (401 CO_AUT205), proving the route is wired.
	t.Run("console", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/console/v0/auth/credentials", "", "", nil)
		if resp.StatusCode != http.StatusUnauthorized || httpErrorCode(t, body) != "CO_AUT205" {
			t.Errorf("GET /console/v0/auth/credentials = %d %s, want 401 CO_AUT205", resp.StatusCode, body)
		}
	})

	// 4. oauth: the five OAuth endpoints live at the root (/authorize,
	// /authorize/status, /token, /register, /revoke — the spec provides no
	// /oauth prefix). POST /token with missing parameters is 400 from the
	// token endpoint (rate limiter and form parser run), while /oauth/token
	// is the router's 404.
	t.Run("oauth", func(t *testing.T) {
		resp, body := do(http.MethodPost, "/token", "application/x-www-form-urlencoded", "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /token (missing parameters) = %d %s, want 400", resp.StatusCode, body)
		}
		if code := httpErrorCode(t, body); code == "" {
			t.Errorf("POST /token error body lacks catalog code: %s", body)
		}
		resp, body = do(http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", "", nil)
		if resp.StatusCode != http.StatusNotFound || httpErrorCode(t, body) != "SV_REQ301" {
			t.Errorf("POST /oauth/token = %d %s, want 404 SV_REQ301 (no /oauth prefix in the spec)", resp.StatusCode, body)
		}
	})

	// 5. api: GET /api/v0/events without a bearer token is 401 SV_OAU201.
	t.Run("api", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/api/v0/events", "", "", nil)
		if resp.StatusCode != http.StatusUnauthorized || httpErrorCode(t, body) != "SV_OAU201" {
			t.Errorf("GET /api/v0/events = %d %s, want 401 SV_OAU201", resp.StatusCode, body)
		}
	})

	// 6. board: GET /board/v0/threads without a token is refused (401/403)
	// and carries the Board schema version middleware header.
	t.Run("board", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/board/v0/threads", "", "", nil)
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET /board/v0/threads = %d %s, want 401 or 403", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Suzume-Schema-Version") == "" {
			t.Errorf("board response lacks X-Suzume-Schema-Version: %v", resp.Header)
		}
	})

	// 7. share: GET /f/nonexistent-token is the share entry's 404.
	t.Run("share", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/f/nonexistent-token", "", "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET /f/nonexistent-token = %d %s, want 404", resp.StatusCode, body)
		}
	})

	// 8. dav: OPTIONS /dav/ reaches the WebDAV entry. On the plaintext
	// loopback listener without a trusted proxy the entry refuses with its
	// HTTPS-required error SV_AUT201 (catalog HTTP status 403, detail "HTTPS
	// is required for /dav/"); an authenticated HTTPS-style request would
	// answer 200 DAV: 1. Either way it is the dav entry (and not the router's
	// 404) that answered.
	t.Run("dav", func(t *testing.T) {
		resp, body := do(http.MethodOptions, "/dav/", "", "", nil)
		if resp.StatusCode == http.StatusOK {
			if !strings.Contains(resp.Header.Get("DAV"), "1") {
				t.Errorf("OPTIONS /dav/ = 200 but DAV header = %q", resp.Header.Get("DAV"))
			}
			return
		}
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			t.Errorf("OPTIONS /dav/ = %d %s, want 200 DAV: 1, 401 or 403", resp.StatusCode, body)
			return
		}
		if code := httpErrorCode(t, body); code != "SV_AUT201" && code != "SV_OAU201" {
			t.Errorf("OPTIONS /dav/ = %d %s, want SV_AUT201 or SV_OAU201", resp.StatusCode, body)
		}
	})

	// 9. mcp: POST /mcp without a bearer token is 401 SV_OAU201 with a
	// WWW-Authenticate challenge naming the MCP resource metadata.
	t.Run("mcp", func(t *testing.T) {
		resp, body := do(http.MethodPost, "/mcp", "application/json", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, nil)
		if resp.StatusCode != http.StatusUnauthorized || httpErrorCode(t, body) != "SV_OAU201" {
			t.Errorf("POST /mcp = %d %s, want 401 SV_OAU201", resp.StatusCode, body)
		}
		challenge := resp.Header.Get("WWW-Authenticate")
		if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, "resource_metadata=") {
			t.Errorf("POST /mcp WWW-Authenticate = %q, want Bearer resource_metadata challenge", challenge)
		}
	})

	// 10. unknown path: the router's catch-all 404 SV_REQ301.
	t.Run("unknown path", func(t *testing.T) {
		resp, body := do(http.MethodGet, "/no-such-path", "", "", nil)
		if resp.StatusCode != http.StatusNotFound || httpErrorCode(t, body) != "SV_REQ301" {
			t.Errorf("GET /no-such-path = %d %s, want 404 SV_REQ301", resp.StatusCode, body)
		}
	})

	// 11. graceful shutdown: canceling the context ends serve without error,
	// prints "serve stopped", removes the console socket and closes the TCP
	// listener.
	t.Run("graceful shutdown", func(t *testing.T) {
		code, stdout, stderr := stop()
		if code != 0 {
			t.Fatalf("serve exit = %d after cancel, want 0 (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stdout, "serve stopped") {
			t.Errorf("serve stdout = %q, want \"serve stopped\"", stdout)
		}
		if !strings.Contains(stdout, "http listening: http://"+ready.HTTPAddr) {
			t.Errorf("serve stdout = %q, want http listening line for %s", stdout, ready.HTTPAddr)
		}
		if !strings.Contains(stdout, "console socket listening: "+env.socketPath) {
			t.Errorf("serve stdout = %q, want console socket listening line", stdout)
		}
		if _, err := os.Lstat(env.socketPath); !os.IsNotExist(err) {
			t.Errorf("console socket left behind after graceful shutdown: %v", err)
		}
		conn, err := net.DialTimeout("tcp", ready.HTTPAddr, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Errorf("HTTP listener %s still accepts connections after shutdown", ready.HTTPAddr)
		}
	})
}

// writeSelfSignedCert creates a self-signed ECDSA P-256 certificate for
// 127.0.0.1 and returns the PEM file paths (mode 0600).
func writeSelfSignedCert(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// TestServeDirectTLS checks the direct TLS branch: with both [server] tls_cert
// and tls_key set, serve terminates TLS on the TCP listener (the router is
// reachable over https, /dav/ sees R.TLS and proceeds to Basic auth instead of
// refusing for lack of HTTPS, and plaintext http:// is refused by the TLS
// handshake), and still shuts down cleanly.
func TestServeDirectTLS(t *testing.T) {
	env := newCLIEnv(t)
	if code, _, stderr := env.init(t); code != 0 {
		t.Fatalf("init exit %d: %s", code, stderr)
	}
	certPath, keyPath := writeSelfSignedCert(t, t.TempDir())
	cfgPath := writeTempConfig(t, fmt.Sprintf("[server]\ntls_cert = %q\ntls_key = %q\n", certPath, keyPath))

	// SUZUMEMCP_SERVER_LISTEN=127.0.0.1:0 (from newCLIEnv) overrides the file's
	// default listen address so the test takes an ephemeral port.
	args := []string{"serve", "--config", cfgPath, "--data-dir", env.dataDir, "--master-key-path", env.keyPath, "--socket", env.socketPath}
	ready, stop := startReadyServe(t, args)
	if !ready.TLS {
		t.Fatalf("serve with tls_cert+tls_key must report TLS: %+v", ready)
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			// Self-signed test certificate for 127.0.0.1.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get("https://" + ready.HTTPAddr + "/api/v0/meta")
	if err != nil {
		t.Fatalf("GET /api/v0/meta over TLS: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v0/meta over TLS = %d %s", resp.StatusCode, body)
	}
	if resp.TLS == nil {
		t.Errorf("response is not TLS")
	}

	// /dav/ over direct TLS: HTTPS is satisfied, so instead of SV_AUT201 the
	// entry demands Basic authentication (401 SV_OAU201 + Basic challenge).
	req, err := http.NewRequest(http.MethodOptions, "https://"+ready.HTTPAddr+"/dav/", nil)
	if err != nil {
		t.Fatal(err)
	}
	davResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("OPTIONS /dav/ over TLS: %v", err)
	}
	davBody, _ := io.ReadAll(davResp.Body)
	davResp.Body.Close()
	if davResp.StatusCode != http.StatusUnauthorized || httpErrorCode(t, davBody) != "SV_OAU201" {
		t.Errorf("OPTIONS /dav/ over TLS = %d %s, want 401 SV_OAU201 (Basic auth challenge)", davResp.StatusCode, davBody)
	}
	if !strings.HasPrefix(davResp.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Errorf("OPTIONS /dav/ over TLS WWW-Authenticate = %q, want Basic challenge", davResp.Header.Get("WWW-Authenticate"))
	}

	// Plaintext HTTP against the TLS listener never reaches the router: Go's
	// TLS server answers a plaintext HTTP/1.x request with 400.
	plainClient := &http.Client{Timeout: 5 * time.Second}
	if plainResp, perr := plainClient.Get("http://" + ready.HTTPAddr + "/api/v0/meta"); perr == nil {
		plainResp.Body.Close()
		if plainResp.StatusCode == http.StatusOK {
			t.Errorf("plaintext http to the direct-TLS listener served the API with 200")
		}
	}

	code, stdout, stderr := stop()
	if code != 0 {
		t.Fatalf("TLS serve exit = %d after cancel, want 0 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stdout, "https listening: https://"+ready.HTTPAddr) {
		t.Errorf("serve stdout = %q, want https listening line for %s", stdout, ready.HTTPAddr)
	}
	if _, err := os.Lstat(env.socketPath); !os.IsNotExist(err) {
		t.Errorf("console socket left behind after graceful shutdown: %v", err)
	}
}
