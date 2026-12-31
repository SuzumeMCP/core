package platform

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// ErrEmptySalt is returned when a hash salt is empty. Callers must pass the
// server-held random salt (the ip_hash_salt secret).
var ErrEmptySalt = errors.New("platform: hash salt must not be empty")

// HashIP returns the lowercase-hex HMAC-SHA-256 (64 characters) of the
// normalised client IP: IPv4-mapped IPv6 addresses are unmapped and zones are
// dropped, and "host:port" from RemoteAddr is accepted. The raw IP is never
// persisted or logged; only this pseudonym is. Unparsable input is still
// hashed deterministically under a "raw:" domain so buckets remain stable.
func HashIP(salt []byte, ip string) (string, error) {
	if len(salt) == 0 {
		return "", ErrEmptySalt
	}
	return hashParts(salt, "ip", normalizeIPString(ip)), nil
}

// HashUserAgent returns the lowercase-hex HMAC-SHA-256 (64 characters) of a
// User-Agent string.
func HashUserAgent(salt []byte, ua string) (string, error) {
	if len(salt) == 0 {
		return "", ErrEmptySalt
	}
	return hashParts(salt, "ua", ua), nil
}

// hashParts domain-separates the HMAC input so an IP hash can never equal a
// User-Agent hash made with the same salt.
func hashParts(salt []byte, domain string, parts ...string) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(domain))
	for _, p := range parts {
		m.Write([]byte{0})
		m.Write([]byte(p))
	}
	return hex.EncodeToString(m.Sum(nil))
}

// ParseIP parses a bare IP address or a "host:port" (as in
// http.Request.RemoteAddr) into an unzoned, IPv4-unmapped netip.Addr.
func ParseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if p, err := strconv.Atoi(port); err == nil && p >= 0 && p <= 65535 {
			if addr, err := netip.ParseAddr(host); err == nil {
				return addr.Unmap().WithZone(""), true
			}
		}
	}
	return netip.Addr{}, false
}

// parseBareIP parses a forwarding-header value: a bare IP address only, with no
// port and no zone.
func parseBareIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func normalizeIPString(s string) string {
	if addr, ok := ParseIP(s); ok {
		return addr.String()
	}
	return "raw:" + strings.TrimSpace(s)
}

// ProxyTrust decides whether forwarding headers (X-Forwarded-For,
// CF-Connecting-IP) may be believed. With an empty prefix list nothing is
// trusted: those headers are ignored entirely and RemoteAddr is the client
// address. A nil *ProxyTrust behaves like an empty list.
type ProxyTrust struct {
	prefixes []netip.Prefix
}

// NewProxyTrust builds a trust list from CIDR strings such as "10.0.0.0/8" or
// "fd00::/8". Bare addresses are rejected: a proxy rule must be a network.
// An empty list is valid and trusts nobody.
func NewProxyTrust(cidrs []string) (*ProxyTrust, error) {
	t := &ProxyTrust{}
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("platform: invalid trusted proxy CIDR %q: %w", raw, err)
		}
		if pfx.Addr().Zone() != "" {
			return nil, fmt.Errorf("platform: trusted proxy CIDR %q must not carry a zone", raw)
		}
		t.prefixes = append(t.prefixes, pfx.Masked())
	}
	return t, nil
}

// IsTrusted reports whether addr is one of the configured trusted proxies.
func (t *ProxyTrust) IsTrusted(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range t.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// TrustsAny reports whether at least one proxy CIDR is trusted.
func (t *ProxyTrust) TrustsAny() bool { return t != nil && len(t.prefixes) > 0 }

// ClientIP returns the client address for r. Forwarding headers are read only
// when the immediate peer (RemoteAddr) is a trusted proxy; otherwise — and
// always when the trust list is empty — RemoteAddr is returned and
// X-Forwarded-For and CF-Connecting-IP are ignored.
//
// From a trusted peer, CF-Connecting-IP wins when it parses as a bare IP.
// Otherwise X-Forwarded-For is walked right-to-left, skipping trusted proxies;
// the first untrusted hop is the client. A malformed X-Forwarded-For entry
// makes the header unusable (fail closed): the trusted peer address is returned.
func (t *ProxyTrust) ClientIP(r *http.Request) netip.Addr {
	if r == nil {
		return netip.Addr{}
	}
	peer, ok := ParseIP(r.RemoteAddr)
	if !ok {
		return netip.Addr{}
	}
	if !t.IsTrusted(peer) {
		return peer
	}
	if cf, ok := parseBareIP(r.Header.Get("CF-Connecting-IP")); ok {
		return cf
	}
	var hops []netip.Addr
	for _, value := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			addr, ok := parseBareIP(part)
			if !ok {
				return peer
			}
			hops = append(hops, addr)
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !t.IsTrusted(hops[i]) {
			return hops[i]
		}
	}
	if len(hops) > 0 {
		// Every hop is a trusted proxy: the leftmost entry is the origin.
		return hops[0]
	}
	return peer
}
