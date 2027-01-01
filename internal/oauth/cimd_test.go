package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func cimdResponse(status int, contentType, body string) *http.Response {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func TestValidateCIMDURL(t *testing.T) {
	good := []string{
		"https://client.example.test/oauth/client.json",
		"https://client.example.test:8443/client.json",
	}
	for _, u := range good {
		if err := validateCIMDURL(u); err != nil {
			t.Errorf("validateCIMDURL(%q) = %v, want ok", u, err)
		}
	}
	bad := []string{
		"",
		"http://client.example.test/client.json",
		"ftp://client.example.test/client.json",
		"https://user:pass@client.example.test/client.json",
		"https://client.example.test/client.json#frag",
		"https:///client.json",
		"javascript:alert(1)",
	}
	for _, u := range bad {
		err := validateCIMDURL(u)
		if err == nil || err.Code != "SV_OAU103" {
			t.Errorf("validateCIMDURL(%q) = %v, want SV_OAU103", u, err)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":              true,
		"93.184.216.34":        true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"10.0.0.1":             false,
		"172.16.5.4":           false,
		"192.168.1.1":          false,
		"169.254.169.254":      false,
		"100.64.0.1":           false,
		"0.0.0.0":              false,
		"224.0.0.1":            false,
		"::1":                  false,
		"::":                   false,
		"fc00::1":              false,
		"fd12:3456::1":         false,
		"fe80::1":              false,
		"2001:db8::1":          false,
		"::ffff:127.0.0.1":     false,
		"64:ff9b::7f00:1":      false,
	}
	for s, want := range cases {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", s, err)
		}
		if got := isPublicIP(a); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", s, got, want)
		}
	}
	if isPublicIP(netip.Addr{}) {
		t.Errorf("isPublicIP(zero) = true, want false")
	}
}

func TestSafeDialContextBlocksNonPublicAndDialsValidatedIP(t *testing.T) {
	ctx := context.Background()
	dialErr := errors.New("dial called")
	newDial := func(record *string) func(context.Context, string, string) (net.Conn, error) {
		return func(_ context.Context, _, addr string) (net.Conn, error) {
			*record = addr
			return nil, dialErr
		}
	}

	t.Run("literal loopback is blocked before dial", func(t *testing.T) {
		called := ""
		d := safeDialContext(nil, newDial(&called))
		if _, err := d(ctx, "tcp", "127.0.0.1:443"); err == nil || err == dialErr {
			t.Fatalf("err = %v, want block error", err)
		}
		if called != "" {
			t.Errorf("dial called with %q, want blocked", called)
		}
	})

	t.Run("resolved private IP is blocked", func(t *testing.T) {
		called := ""
		d := safeDialContext(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.5")}, nil
		}, newDial(&called))
		if _, err := d(ctx, "tcp", "client.example.test:443"); err == nil || err == dialErr {
			t.Fatalf("err = %v, want block error", err)
		}
		if called != "" {
			t.Errorf("dial called with %q, want blocked", called)
		}
	})

	t.Run("mixed public/private answers fail closed", func(t *testing.T) {
		called := ""
		d := safeDialContext(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.9")}, nil
		}, newDial(&called))
		if _, err := d(ctx, "tcp", "client.example.test:443"); err == nil || err == dialErr {
			t.Fatalf("err = %v, want block error", err)
		}
		if called != "" {
			t.Errorf("dial called with %q, want blocked", called)
		}
	})

	t.Run("public IP is dialed by validated address, not hostname", func(t *testing.T) {
		called := ""
		d := safeDialContext(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}, newDial(&called))
		if _, err := d(ctx, "tcp", "client.example.test:443"); err != dialErr {
			t.Fatalf("err = %v, want dial to be called", err)
		}
		if called != "93.184.216.34:443" {
			t.Errorf("dialed %q, want 93.184.216.34:443", called)
		}
	})
}

func TestDefaultCIMDTransportBlocksPrivateTargets(t *testing.T) {
	f := newCIMDFetcher(nil, DefaultCIMDMaxBytes, 2*time.Second, DefaultCIMDCacheTTLSec)
	for _, u := range []string{
		"https://127.0.0.1/client.json",
		"https://[::1]/client.json",
		"https://10.0.0.1/client.json",
		"https://169.254.169.254/latest/meta-data",
	} {
		_, _, _, err := f.fetch(context.Background(), u)
		if err == nil || err.Code != "SV_OAU103" {
			t.Errorf("fetch(%s) = %v, want SV_OAU103 (SSRF blocked)", u, err)
		}
	}
}

func TestCIMDFetcherValidatesResponses(t *testing.T) {
	ctx := context.Background()
	goodDoc := `{"client_id":"https://client.example.test/client.json","client_name":"Client","redirect_uris":["https://client.example.test/cb"]}`

	cases := []struct {
		name     string
		status   int
		ct       string
		body     string
		maxBytes int64
		wantCode string // "" means ok
	}{
		{name: "valid", status: 200, ct: "application/json", body: goodDoc},
		{name: "valid with charset", status: 200, ct: "application/json; charset=utf-8", body: goodDoc},
		{name: "redirect refused", status: 302, ct: "application/json", body: goodDoc, wantCode: "SV_OAU103"},
		{name: "not found", status: 404, ct: "application/json", body: "{}", wantCode: "SV_OAU103"},
		{name: "wrong content type", status: 200, ct: "text/html", body: goodDoc, wantCode: "SV_OAU103"},
		{name: "missing content type", status: 200, ct: "", body: goodDoc, wantCode: "SV_OAU103"},
		{name: "too large", status: 200, ct: "application/json", body: goodDoc, maxBytes: int64(len(goodDoc) - 1), wantCode: "SV_OAU103"},
		{name: "invalid json", status: 200, ct: "application/json", body: "{not json", wantCode: "SV_OAU109"},
		{name: "client_id mismatch", status: 200, ct: "application/json", body: `{"client_id":"https://other.example.test/client.json","redirect_uris":["https://client.example.test/cb"]}`, wantCode: "SV_OAU109"},
		{name: "console scope in document", status: 200, ct: "application/json", body: `{"client_name":"x","redirect_uris":["https://client.example.test/cb"],"scope":"mcp.read console.admin"}`, wantCode: "SV_OAU109"},
		{name: "console scope in scopes array", status: 200, ct: "application/json", body: `{"client_name":"x","redirect_uris":["https://client.example.test/cb"],"scopes":["console.web"]}`, wantCode: "SV_OAU109"},
		{name: "confidential method rejected", status: 200, ct: "application/json", body: `{"client_name":"x","redirect_uris":["https://client.example.test/cb"],"token_endpoint_auth_method":"client_secret_basic"}`, wantCode: "SV_OAU109"},
		{name: "no redirect uris", status: 200, ct: "application/json", body: `{"client_name":"x"}`, wantCode: "SV_OAU109"},
		{name: "bad redirect uri", status: 200, ct: "application/json", body: `{"client_name":"x","redirect_uris":["http://evil.example.test/cb"]}`, wantCode: "SV_OAU109"},
		{name: "request wrong url", status: 200, ct: "application/json", body: `{"client_name":"x","redirect_uris":["https://client.example.test/cb"]}`, wantCode: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return cimdResponse(tc.status, tc.ct, tc.body), nil
			})
			maxBytes := tc.maxBytes
			if maxBytes == 0 {
				maxBytes = DefaultCIMDMaxBytes
			}
			f := newCIMDFetcher(rt, maxBytes, 2*time.Second, DefaultCIMDCacheTTLSec)
			doc, _, _, err := f.fetch(ctx, "https://client.example.test/client.json")
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("fetch error = %v, want ok", err)
				}
				if doc.TokenEndpointAuthMethod != "none" {
					t.Errorf("default auth method = %q, want none", doc.TokenEndpointAuthMethod)
				}
				if len(doc.GrantTypes) != 2 || len(doc.ResponseTypes) != 1 {
					t.Errorf("defaults not applied: %+v", doc)
				}
				if doc.ClientName == "" {
					t.Errorf("client name not defaulted")
				}
			} else if err == nil || err.Code != tc.wantCode {
				t.Errorf("fetch error = %v, want %s", err, tc.wantCode)
			}
		})
	}
}

func TestValidateCIMDDocumentConsoleRejections(t *testing.T) {
	url := "https://client.example.test/client.json"
	for _, body := range []string{
		`{"redirect_uris":["https://client.example.test/cb"],"scope":"console"}`,
		`{"redirect_uris":["https://client.example.test/cb"],"scope":"openid console.anything"}`,
		`{"redirect_uris":["https://client.example.test/cb"],"scopes":["console:v0"]}`,
		`{"redirect_uris":["https://client.example.test/cb"],"resource":"console"}`,
		`{"redirect_uris":["https://client.example.test/cb"],"resource":"https://mcp.example.test/console/v0"}`,
	} {
		doc := decodeCIMDDoc(t, body)
		err := validateCIMDDocument(&doc, url)
		if err == nil || err.Code != "SV_OAU109" || err.HTTPStatus != 400 {
			t.Errorf("validateCIMDDocument(%s) = %v, want 400 SV_OAU109", body, err)
		}
	}
}

func decodeCIMDDoc(t *testing.T, body string) cimdDocument {
	t.Helper()
	var doc cimdDocument
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode doc: %v", err)
	}
	return doc
}

func TestNormalizeResource(t *testing.T) {
	s := &Service{publicURL: "https://mcp.example.test"}
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "mcp", true},
		{"mcp", "mcp", true},
		{"api", "api", true},
		{"board", "board", true},
		{"console", "console", true},
		{"https://mcp.example.test/mcp", "mcp", true},
		{"https://mcp.example.test/api/v0", "api", true},
		{"https://mcp.example.test/api/v0/", "api", true},
		{"https://mcp.example.test/board/v0", "board", true},
		{"https://mcp.example.test/console/v0", "console", true},
		{"https://other.example.test/mcp", "", false},
		{"https://mcp.example.test/unknown", "", false},
		{"https://mcp.example.test/mcp?x=1", "", false},
		{"https://mcp.example.test/mcp#frag", "", false},
		{"ftp://mcp.example.test/mcp", "", false},
		{"not a resource", "", false},
	}
	for _, tc := range cases {
		got, err := s.NormalizeResource(tc.in)
		if tc.ok {
			if err != nil || got != tc.want {
				t.Errorf("NormalizeResource(%q) = %q, %v; want %q ok", tc.in, got, err, tc.want)
			}
		} else if err == nil {
			t.Errorf("NormalizeResource(%q) = %q, want error", tc.in, got)
		}
	}
}

func TestConsoleScopeHelpers(t *testing.T) {
	for _, sc := range []string{"console", "console.read", "console:admin", "console/web", "console_x", "mcp.read console.y"} {
		if !hasConsoleScope(sc) {
			t.Errorf("hasConsoleScope(%q) = false, want true", sc)
		}
	}
	for _, sc := range []string{"", "mcp", "mcp.read", "consoles.read", "web.console"} {
		if hasConsoleScope(sc) {
			t.Errorf("hasConsoleScope(%q) = true, want false", sc)
		}
	}
}
