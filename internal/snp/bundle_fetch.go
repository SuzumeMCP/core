package snp

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Remote signed-bundle fetch (§3 "Signed discovery bundle & kill-switch
// verification"): HTTPS only (plain http is permitted solely for loopback
// hosts), every redirect hop is re-validated, downloads are size-capped,
// the digest, pinned-key id and Ed25519 signature are all verified, and any
// failure is fail-closed (the caller keeps the last verified kill switch).
const (
	// MaxBundleBytes caps a fetched protocol.json (1 MiB).
	MaxBundleBytes int64 = 1 << 20
	// MaxBundleSigBytes caps a fetched detached signature.
	MaxBundleSigBytes int64 = 4096
	// MaxBundleRedirects is the redirect hop limit.
	MaxBundleRedirects = 3
	// DefaultBundleFetchTimeout bounds one fetch (bundle + signature).
	DefaultBundleFetchTimeout = 20 * time.Second
)

// Bundle fetch errors. None carries response bytes or key material.
var (
	// ErrBundleFetch means the bundle or signature could not be fetched.
	ErrBundleFetch = errors.New("snp: signed bundle fetch failed")
	// ErrBundleURL means a URL (initial or redirect) violates the transport
	// policy (non-HTTPS non-loopback, credentials, unsupported scheme).
	ErrBundleURL = errors.New("snp: signed bundle URL is not allowed")
	// ErrBundleDigest means sha256(bundle) != signed_bundle.sha256.
	ErrBundleDigest = errors.New("snp: signed bundle digest mismatch")
)

// FetchOptions configures FetchSignedBundle.
type FetchOptions struct {
	// PinnedKeys is the trust anchor list; nil means EmbeddedPinnedKeys().
	// Keys are never taken from discovery metadata.
	PinnedKeys       []PinnedKey
	RevokedKeyIDs    []string
	AllowNonOfficial bool
	Now              time.Time
	// Client is an optional HTTP client; its transport is reused and its
	// redirect policy is replaced by the SNP redirect validation.
	Client *http.Client
	// MaxBundleBytes overrides the 1 MiB protocol.json cap when larger.
	MaxBundleBytes int64
}

// isLoopbackHost reports whether host (hostname, no port) is a loopback name:
// localhost, 127.0.0.0/8 or ::1.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateBundleURL enforces the signed_bundle transport policy: absolute
// http(s) URL without credentials or fragment; https required except for
// loopback hosts.
func ValidateBundleURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil, fmt.Errorf("%w: URL is empty or too long", ErrBundleURL)
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: malformed URL", ErrBundleURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return u, nil
		}
		return nil, fmt.Errorf("%w: plain http is allowed only for loopback hosts", ErrBundleURL)
	default:
		return nil, fmt.Errorf("%w: unsupported scheme", ErrBundleURL)
	}
}

// validateRedirect validates a redirect target and the hop count.
func validateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > MaxBundleRedirects {
		return fmt.Errorf("%w: too many redirects", ErrBundleURL)
	}
	if _, err := ValidateBundleURL(req.URL.String()); err != nil {
		return err
	}
	if len(via) > 0 {
		prev := via[len(via)-1].URL
		if strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") && !isLoopbackHost(req.URL.Hostname()) {
			return fmt.Errorf("%w: https to http downgrade", ErrBundleURL)
		}
	}
	return nil
}

func fetchLimited(ctx context.Context, client *http.Client, rawURL string, max int64) ([]byte, error) {
	u, err := ValidateBundleURL(rawURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot build request", ErrBundleFetch)
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "SuzumeMCP-server/snp-bundle")
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBundleURL) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrBundleFetch, sanitizeNetError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: upstream status %d", ErrBundleFetch, resp.StatusCode)
	}
	if resp.ContentLength > max {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrBundleFetch, max)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: response read failed", ErrBundleFetch)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrBundleFetch, max)
	}
	return data, nil
}

// sanitizeNetError reduces a transport error to a short, non-sensitive
// description (never URL credentials or response bodies).
func sanitizeNetError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "timeout"
		}
		return "transport error"
	}
	return "transport error"
}

// VerifySignedBundleBytes verifies a fetched protocol.json + detached Ed25519
// signature against the discovery reference and the pinned key list:
// digest == ref.SHA256, ref.KeyID is a pinned non-revoked key, the Ed25519
// signature verifies over the exact bytes, and protocol.json is official and
// within the accepted version range (major==0 && minor>=2).
func VerifySignedBundleBytes(protocolBytes, sigBytes []byte, ref SignedBundle, opts FetchOptions) (*Bundle, error) {
	if strings.TrimSpace(ref.KeyID) == "" {
		return nil, fmt.Errorf("%w: signed_bundle.key_id is missing", ErrBundleSignature)
	}
	pins := opts.PinnedKeys
	if pins == nil {
		pins = EmbeddedPinnedKeys()
	}
	revoked := make(map[string]bool, len(opts.RevokedKeyIDs))
	for _, id := range opts.RevokedKeyIDs {
		if id = strings.TrimSpace(id); id != "" {
			revoked[id] = true
		}
	}
	if revoked[ref.KeyID] {
		return nil, fmt.Errorf("%w: signed_bundle.key_id is revoked", ErrBundleRevoked)
	}
	// Keys MUST NOT be taken from discovery metadata: only a pre-pinned key
	// whose id equals key_id is accepted.
	var pin *PinnedKey
	for i := range pins {
		if pins[i].KeyID == ref.KeyID && len(pins[i].PublicKey) == ed25519.PublicKeySize {
			pin = &pins[i]
			break
		}
	}
	if pin == nil {
		return nil, fmt.Errorf("%w: signed_bundle.key_id is not a pinned release key", ErrBundleSignature)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature is not a 64-byte Ed25519 signature", ErrBundleSignature)
	}
	// (a) sha256(bundle bytes) == signed_bundle.sha256 (constant time).
	wantHex, ok := strings.CutPrefix(strings.ToLower(ref.SHA256), "sha256:")
	if !ok || len(wantHex) != 64 {
		return nil, fmt.Errorf("%w: signed_bundle.sha256 is malformed", ErrBundleDigest)
	}
	want, derr := hex.DecodeString(wantHex)
	if derr != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("%w: signed_bundle.sha256 is malformed", ErrBundleDigest)
	}
	sum := sha256.Sum256(protocolBytes)
	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return nil, fmt.Errorf("%w: protocol.json bytes do not match signed_bundle.sha256", ErrBundleDigest)
	}
	// (c) Ed25519 signature over the exact bundle bytes with the pinned key.
	if !ed25519.Verify(pin.PublicKey, protocolBytes, sigBytes) {
		return nil, fmt.Errorf("%w: Ed25519 signature did not verify with the pinned key", ErrBundleSignature)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// (4) parse + version acceptance + disabled[] validation.
	b, perr := parseProtocolBundle(protocolBytes, pin.KeyID, now, opts.AllowNonOfficial)
	if perr != nil {
		return nil, perr
	}
	return b, nil
}

// FetchSignedBundle fetches the signed bundle referenced by a discovery
// signed_bundle object (protocol.json and protocol.json.sig) over the
// validated transport and verifies it with the pinned release key. Any error
// is fail-closed: callers keep the last verified kill switch.
func FetchSignedBundle(ctx context.Context, ref SignedBundle, opts FetchOptions) (*Bundle, error) {
	if _, err := ValidateBundleURL(ref.URL); err != nil {
		return nil, err
	}
	if _, err := ValidateBundleURL(ref.SigURL); err != nil {
		return nil, err
	}
	base := opts.Client
	if base == nil {
		base = &http.Client{Timeout: DefaultBundleFetchTimeout}
	}
	client := *base
	client.CheckRedirect = validateRedirect
	maxBundle := opts.MaxBundleBytes
	if maxBundle <= 0 {
		maxBundle = MaxBundleBytes
	}
	if maxBundle > 8*MaxBundleBytes {
		maxBundle = 8 * MaxBundleBytes
	}
	protocolBytes, err := fetchLimited(ctx, &client, ref.URL, maxBundle)
	if err != nil {
		return nil, err
	}
	sigBytes, err := fetchLimited(ctx, &client, ref.SigURL, MaxBundleSigBytes)
	if err != nil {
		return nil, err
	}
	return VerifySignedBundleBytes(protocolBytes, sigBytes, ref, opts)
}
