package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
)

// cimdDocument is the Client ID Metadata Document (CIMD) a client publishes
// at its HTTPS client_id URL. Unknown fields are ignored.
type cimdDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientURI               string   `json:"client_uri"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
	Scopes                  []string `json:"scopes"`
	Resource                string   `json:"resource"`
}

// cimdFetcher performs hardened HTTPS fetches of CIMD documents: HTTPS only,
// redirects refused, Content-Type and size bounds enforced, and (for the
// default transport) connection-time public-IP validation against SSRF.
type cimdFetcher struct {
	client   *http.Client
	maxBytes int64
	cacheTTL int64
}

func newCIMDFetcher(rt http.RoundTripper, maxBytes int64, timeout time.Duration, cacheTTL int64) cimdFetcher {
	if rt == nil {
		rt = newSSRFTransport()
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: rt,
		// Refuse redirects: a 3xx response is returned to the caller and
		// rejected as a fetch failure.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return cimdFetcher{client: client, maxBytes: maxBytes, cacheTTL: cacheTTL}
}

// validateCIMDURL enforces that a CIMD client_id is a clean https URL.
func validateCIMDURL(raw string) *errors.Error {
	if raw == "" || len(raw) > 2048 {
		return oauthErr("SV_OAU103", "CIMD client_id URL is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return oauthErr("SV_OAU103", "CIMD client_id must be an absolute https URL")
	}
	return nil
}

// fetch retrieves and validates one CIMD document. It returns the parsed
// document and the raw body (stored in oauth_clients.metadata_json/cimd_cache).
func (f *cimdFetcher) fetch(ctx context.Context, clientIDURL string) (cimdDocument, string, string, *errors.Error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientIDURL, nil)
	if err != nil {
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "SuzumeMCP-CIMD/1.0")

	resp, err := f.client.Do(req)
	if err != nil {
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD document could not be fetched")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Includes 3xx redirects (refused above) and every non-200 status.
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD fetch returned a non-200 status or redirect")
	}
	ct := resp.Header.Get("Content-Type")
	mediaType, _, merr := mime.ParseMediaType(ct)
	if merr != nil {
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD response has an invalid Content-Type")
	}
	mt := strings.ToLower(mediaType)
	if mt != "application/json" && !strings.HasSuffix(mt, "+json") {
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD response must be application/json")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD document could not be read")
	}
	if int64(len(body)) > f.maxBytes {
		return cimdDocument{}, "", "", oauthErr("SV_OAU103", "CIMD document exceeds the size limit")
	}
	var doc cimdDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return cimdDocument{}, "", "", oauthErr("SV_OAU109", "CIMD document is not valid JSON client metadata")
	}
	if verr := validateCIMDDocument(&doc, clientIDURL); verr != nil {
		return cimdDocument{}, "", "", verr
	}
	return doc, string(body), resp.Header.Get("ETag"), nil
}

// validateCIMDDocument checks a CIMD document. A console-family scope inside
// the document is rejected with 400 SV_OAU109 (redirects prohibited).
func validateCIMDDocument(doc *cimdDocument, clientIDURL string) *errors.Error {
	if doc.ClientID != "" && doc.ClientID != clientIDURL {
		return oauthErr("SV_OAU109", "CIMD document client_id does not match its URL")
	}
	if doc.Scope != "" {
		if !validScopeString(doc.Scope) {
			return oauthErr("SV_OAU109", "CIMD document scope is malformed")
		}
		if hasConsoleScope(doc.Scope) {
			return oauthErr("SV_OAU109", "CIMD document must not request console scopes")
		}
	}
	for _, sc := range doc.Scopes {
		if hasConsoleScope(sc) {
			return oauthErr("SV_OAU109", "CIMD document must not request console scopes")
		}
	}
	if strings.TrimSpace(doc.Resource) != "" && isConsoleResourceHint(doc.Resource) {
		return oauthErr("SV_OAU109", "CIMD document must not target the console resource")
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > 20 {
		return oauthErr("SV_OAU109", "CIMD document must list between 1 and 20 redirect_uris")
	}
	for _, uri := range doc.RedirectURIs {
		if !validateRedirectURI(uri) {
			return oauthErr("SV_OAU109", "CIMD document contains an invalid redirect_uri")
		}
	}
	if doc.ClientURI != "" {
		u, err := url.Parse(doc.ClientURI)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return oauthErr("SV_OAU109", "CIMD document client_uri must be an https URL")
		}
	}
	if doc.TokenEndpointAuthMethod != "" && doc.TokenEndpointAuthMethod != "none" {
		// A metadata document cannot carry a shared secret, so only public
		// clients (token_endpoint_auth_method=none) are accepted.
		return oauthErr("SV_OAU109", "CIMD clients must use token_endpoint_auth_method=none")
	}
	grants, gerr := normalizeGrantTypes(doc.GrantTypes)
	if gerr != nil {
		return gerr
	}
	doc.GrantTypes = grants
	responses, rerr := normalizeResponseTypes(doc.ResponseTypes)
	if rerr != nil {
		return rerr
	}
	doc.ResponseTypes = responses
	doc.TokenEndpointAuthMethod = "none"
	if strings.TrimSpace(doc.ClientName) == "" {
		if u, err := url.Parse(clientIDURL); err == nil {
			doc.ClientName = u.Hostname()
		} else {
			doc.ClientName = "cimd-client"
		}
	}
	if len(doc.ClientName) > 200 {
		doc.ClientName = doc.ClientName[:200]
	}
	return nil
}

// isConsoleResourceHint reports whether an un-normalized resource value points
// at the console audience (short name or URL path).
func isConsoleResourceHint(raw string) bool {
	r := strings.TrimSpace(raw)
	if r == "" {
		return false
	}
	if strings.EqualFold(r, AudienceConsole) {
		return true
	}
	u, err := url.Parse(r)
	if err != nil {
		return false
	}
	if strings.HasPrefix(strings.ToLower(u.Path), "/console") {
		return true
	}
	return false
}

// --- SSRF-hardened transport ---------------------------------------------

// newSSRFTransport builds the default CIMD transport. At connection time it
// resolves the host itself, rejects any non-public address (loopback, private,
// link-local, multicast, ...), and dials the validated IP directly so a second
// DNS answer cannot redirect the connection (DNS rebinding).
func newSSRFTransport() http.RoundTripper {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil, // never route CIMD fetches through an environment proxy
		DialContext: safeDialContext(
			func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			},
			dialer.DialContext,
		),
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		MaxConnsPerHost:       2,
		ForceAttemptHTTP2:     true,
	}
	return tr
}

// safeDialContext returns a DialContext that validates every resolved address
// right before connecting. lookup and dial are parameters so tests can prove
// the private-IP rejection and the dial-by-validated-IP behaviour offline.
func safeDialContext(
	lookup func(ctx context.Context, host string) ([]netip.Addr, error),
	dial func(ctx context.Context, network, address string) (net.Conn, error),
) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("cimd: invalid dial address")
		}
		var addrs []netip.Addr
		if ip, perr := netip.ParseAddr(host); perr == nil {
			addrs = []netip.Addr{ip}
		} else {
			if lookup == nil {
				return nil, fmt.Errorf("cimd: no resolver")
			}
			resolved, lerr := lookup(ctx, host)
			if lerr != nil || len(resolved) == 0 {
				return nil, fmt.Errorf("cimd: host could not be resolved")
			}
			addrs = resolved
		}
		var chosen netip.Addr
		for _, a := range addrs {
			a = a.Unmap()
			if !isPublicIP(a) {
				return nil, fmt.Errorf("cimd: blocked non-public address")
			}
			if !chosen.IsValid() {
				chosen = a
			}
		}
		if !chosen.IsValid() {
			return nil, fmt.Errorf("cimd: no usable address")
		}
		return dial(ctx, network, net.JoinHostPort(chosen.String(), port))
	}
}

// blockedPrefixes are special-purpose ranges beyond netip.Addr's helpers.
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",       // "this" network
		"100.64.0.0/10",   // carrier-grade NAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // reserved
		"255.255.255.255/32",
		"64:ff9b::/96",  // NAT64
		"100::/64",      // discard-only
		"2001::/32",     // Teredo
		"2001:db8::/32", // documentation
		"2002::/16",     // 6to4
		"fc00::/7",      // unique local
		"fe80::/10",     // link local
		"ff00::/8",      // multicast
		"::/128",        // unspecified
		"::1/128",       // loopback
	} {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

// isPublicIP reports whether a is a global-unicast address suitable for an
// outbound CIMD fetch.
func isPublicIP(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast()
}
