package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
)

// dpopHeader is the JOSE header of a DPoP proof (RFC 9449 §4.2).
type dpopHeader struct {
	Typ string          `json:"typ"`
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
}

// dpopClaims are the required payload claims of a DPoP proof.
type dpopClaims struct {
	JTI   string          `json:"jti"`
	HTM   string          `json:"htm"`
	HTU   string          `json:"htu"`
	IAT   json.RawMessage `json:"iat"`
	Nonce string          `json:"nonce"`
	ATH   string          `json:"ath"`
}

// jwkEC is the public EC JWK accepted inside a DPoP proof. Only P-256
// (ES256) is allowed; private key parameters are rejected.
type jwkEC struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// NewDPoPNonce issues a fresh server DPoP nonce (128-bit CSPRNG), stores its
// hash in dpop_nonces and returns the raw value to be sent in the DPoP-Nonce
// response header.
func (s *Service) NewDPoPNonce(ctx context.Context) (string, error) {
	raw, err := platform.NewNonce(16)
	if err != nil {
		return "", err
	}
	now := s.nowUnix()
	if err := s.st.InsertDPoPNonce(ctx, s.hashNonce(raw), now, now+DefaultDPoPNonceTTLSec); err != nil {
		return "", err
	}
	return raw, nil
}

// verifyDPoP validates a DPoP proof for an HTTP method and absolute target
// URL. When accessToken is non-empty the proof must bind to it through ath
// (constant-time comparison). It returns the JWK thumbprint (cnf.jkt).
//
// Errors: SV_OAU206 INVALID_DPOP_PROOF for a malformed/unsupported proof
// (alg none/HS256/anything but ES256, private JWK parameter d, iat outside
// ±60s, htm/htu mismatch, invalid signature, jti replay, ath mismatch);
// SV_OAU208 USE_DPOP_NONCE when the nonce claim is missing, unknown or expired.
func (s *Service) verifyDPoP(ctx context.Context, proof, method, targetURL, accessToken string) (string, *errors.Error) {
	if strings.TrimSpace(proof) == "" {
		return "", oauthErr("SV_OAU206", "DPoP proof is required")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", oauthErr("SV_OAU206", "DPoP proof is not a compact JWS")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerJSON) > 8192 {
		return "", oauthErr("SV_OAU206", "DPoP header is malformed")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadJSON) > 16384 {
		return "", oauthErr("SV_OAU206", "DPoP payload is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return "", oauthErr("SV_OAU206", "DPoP signature is malformed")
	}

	var hdr dpopHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return "", oauthErr("SV_OAU206", "DPoP header is not valid JSON")
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") {
		return "", oauthErr("SV_OAU206", "DPoP typ must be dpop+jwt")
	}
	// ES256 only: none, HS*, RS*, PS* and ES384/512 are rejected.
	if hdr.Alg != "ES256" {
		return "", oauthErr("SV_OAU206", "DPoP alg must be ES256")
	}
	pub, ok := parseDPoPJWK(hdr.JWK)
	if !ok {
		return "", oauthErr("SV_OAU206", "DPoP jwk must be a public EC P-256 key without private parameters")
	}

	// Verify the ES256 signature over the ASCII signing input.
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	sv := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, sv) {
		return "", oauthErr("SV_OAU206", "DPoP signature verification failed")
	}

	var claims dpopClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return "", oauthErr("SV_OAU206", "DPoP payload is not valid JSON")
	}
	if claims.JTI == "" || len(claims.JTI) > 64 {
		return "", oauthErr("SV_OAU206", "DPoP jti is required")
	}
	if claims.HTM != method {
		return "", oauthErr("SV_OAU206", "DPoP htm does not match the HTTP method")
	}
	if !htuMatches(claims.HTU, targetURL) {
		return "", oauthErr("SV_OAU206", "DPoP htu does not match the request URL")
	}
	iat, ok := parseJSONInt64(claims.IAT)
	if !ok {
		return "", oauthErr("SV_OAU206", "DPoP iat must be an integer")
	}
	now := s.nowUnix()
	if iat < now-DPoPClockSkewSec || iat > now+DPoPClockSkewSec {
		return "", oauthErr("SV_OAU206", "DPoP iat is outside the allowed ±60 seconds")
	}
	if accessToken != "" {
		wantATH := sha256Base64URL(accessToken)
		if claims.ATH == "" || !constantTimeEqual(claims.ATH, wantATH) {
			return "", oauthErr("SV_OAU206", "DPoP ath does not match the access token")
		}
	}

	// Server-issued nonce is mandatory (retryable 401 SV_OAU208).
	if claims.Nonce == "" {
		return "", oauthErr("SV_OAU208", "DPoP-Nonce is required")
	}
	valid, nerr := s.st.ValidDPoPNonce(ctx, s.hashNonce(claims.Nonce), now)
	if nerr != nil {
		return "", internalErr("DPoP nonce lookup failed")
	}
	if !valid {
		return "", oauthErr("SV_OAU208", "DPoP-Nonce is invalid or expired")
	}

	// jti replay protection: one (kind=dpop_jti, key=jkt, jti) proof only.
	jkt := jwkThumbprint(hdr.JWK)
	fresh, uerr := s.st.UseNonce(ctx, "dpop_jti", jkt, sha256Hex(claims.JTI), now, now+2*DPoPClockSkewSec)
	if uerr != nil {
		return "", internalErr("DPoP replay cache write failed")
	}
	if !fresh {
		return "", oauthErr("SV_OAU206", "DPoP jti was already used")
	}
	return jkt, nil
}

// parseDPoPJWK parses the public JWK of a DPoP proof. Private or symmetric
// key material (d, k, p, q, dp, dq, qi, oth) is rejected outright.
func parseDPoPJWK(raw json.RawMessage) (*ecdsa.PublicKey, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, false
	}
	for _, forbidden := range []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"} {
		if _, present := fields[forbidden]; present {
			return nil, false
		}
	}
	var jwk jwkEC
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, false
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, false
	}
	xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xb) != 32 {
		return nil, false
	}
	yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yb) != 32 {
		return nil, false
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	if !curve.IsOnCurve(x, y) {
		return nil, false
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, true
}

// jwkThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url) of
// an EC P-256 public JWK: sha256({"crv":"P-256","kty":"EC","x":"...","y":"..."}).
func jwkThumbprint(raw json.RawMessage) string {
	var jwk jwkEC
	_ = json.Unmarshal(raw, &jwk)
	canonical := `{"crv":"` + jwk.Crv + `","kty":"` + jwk.Kty + `","x":"` + jwk.X + `","y":"` + jwk.Y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// parseJSONInt64 accepts only a JSON integer literal (no string, no fraction).
func parseJSONInt64(raw json.RawMessage) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || strings.ContainsAny(s, `.eE"`) {
		return 0, false
	}
	var v int64
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return 0, false
	}
	return v, true
}

// htuMatches compares a DPoP htu claim with the request URL after stripping
// query and fragment, lowercasing scheme and host, and dropping default ports.
func htuMatches(htu, target string) bool {
	a, ok1 := normalizeHTU(htu)
	b, ok2 := normalizeHTU(target)
	return ok1 && ok2 && a == b
}

func normalizeHTU(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + hostPort + path, true
}
