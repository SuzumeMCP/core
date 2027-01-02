package consoleauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

type dpopHeader struct {
	Typ string          `json:"typ"`
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
}

type dpopClaims struct {
	JTI   string          `json:"jti"`
	HTM   string          `json:"htm"`
	HTU   string          `json:"htu"`
	IAT   json.RawMessage `json:"iat"`
	Nonce string          `json:"nonce"`
	ATH   string          `json:"ath"`
}

// issueDPoPNonce creates a fresh single-use server DPoP nonce, stores its hash
// in dpop_nonces and returns the raw value for the DPoP-Nonce header.
func (s *Service) issueDPoPNonce(ctx context.Context) string {
	raw, err := platform.NewNonce(16)
	if err != nil {
		return ""
	}
	now := s.nowUnix()
	if err := s.st.InsertDPoPNonce(ctx, sha256Hex(raw), now, now+defaultDPoPNonceTTLSec); err != nil {
		s.log.Error("dpop nonce insert failed", "error", "store")
		return ""
	}
	return raw
}

// parseJSONInt64 decodes a JSON number into int64 without accepting floats or
// strings.
func parseJSONInt64(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || len(raw) > 32 {
		return 0, false
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, false
	}
	return v, true
}

// htuMatches reports whether the proof's htu (scheme://host/path, no query or
// fragment) addresses this request.
func (s *Service) htuMatches(raw string, r *http.Request) bool {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	base, berr := url.Parse(s.absoluteBase(r))
	if berr != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, base.Scheme) || !strings.EqualFold(u.Host, base.Host) {
		return false
	}
	return u.EscapedPath() == r.URL.EscapedPath()
}

// verifyDPoPDeviceProof validates a Console device-key DPoP proof (RFC 9449,
// ES256, public EC P-256 JWK only). accessToken is the bearer of an
// Authorization: DPoP header (empty when the request carries none); when it is
// non-empty the proof must bind to it through ath (constant-time comparison)
// and the token must be a valid aud=console access token whose cnf.jkt is this
// device key's jkt (same rules as oauth.VerifyAccessToken's ath / cnf_jkt).
// It returns the matched device key, the fresh DPoP-Nonce to return when the
// caller must retry with a server nonce (401 CO_AUT208), and a typed fault:
//   - CO_AUT206: malformed proof, non-ES256 alg, non-P-256/private JWK,
//     unknown/inactive key, bad signature, htm/htu mismatch, iat outside
//     ±60 s, replayed jti, or an Authorization: DPoP access token that is
//     invalid or not bound to this device key (ath / cnf.jkt).
//   - CO_AUT208: missing, unknown, expired or reused DPoP-Nonce (retryable).
//   - CO_AUT501: lockout for (principal, IP).
func (s *Service) verifyDPoPDeviceProof(ctx context.Context, proof string, r *http.Request, accessToken string) (store.DeviceKey, string, *Fault) {
	if strings.TrimSpace(proof) == "" {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP proof is required")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP proof is not a compact JWS")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerJSON) > 8192 {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP header is malformed")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadJSON) > 16384 {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP payload is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP signature is malformed")
	}
	var hdr dpopHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP header is not valid JSON")
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP typ must be dpop+jwt")
	}
	if hdr.Alg != "ES256" {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP alg must be ES256")
	}
	pub, ok := parseDPoPPublicJWK(hdr.JWK)
	if !ok {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP jwk must be a public EC P-256 key without private parameters")
	}
	jkt := jwkThumbprintP256(pub)

	key, kerr := s.st.GetDeviceKeyByJKT(ctx, jkt)
	if kerr != nil {
		if store.IsKind(kerr, store.KindNotFound) {
			return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP device key is not registered")
		}
		return store.DeviceKey{}, "", internalFault("device key lookup failed")
	}
	if key.Status != "active" || key.Alg != AlgDeviceDPoP {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP device key is not active or not an ES256 key")
	}
	stored, pok := p256PublicKeyFromSPKI(key.PublicKey)
	if !pok || !sameP256PublicKey(stored, pub) {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP jwk does not match the registered device key")
	}

	ipHash := s.ipHash(r)
	bucket := lockoutBucket(authKindLogin, key.AdminPrincipalID, ipHash)
	if f := s.checkLockout(ctx, authKindLogin, bucket); f != nil {
		return store.DeviceKey{}, "", f
	}

	// Verify ES256 over the ASCII signing input (raw r||s, 64 bytes).
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	rr := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], rr, ss) {
		s.recordFailure(ctx, authKindLogin, bucket)
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP signature verification failed")
	}

	var claims dpopClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP payload is not valid JSON")
	}
	if claims.JTI == "" || len(claims.JTI) > 128 {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP jti is required")
	}
	if claims.HTM != r.Method {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP htm does not match the HTTP method")
	}
	if !s.htuMatches(claims.HTU, r) {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP htu does not match the request URL")
	}
	iat, ok := parseJSONInt64(claims.IAT)
	now := s.nowUnix()
	if !ok || iat < now-dpopClockSkewSec || iat > now+dpopClockSkewSec {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP iat is outside the allowed ±60 seconds")
	}

	// Authorization: DPoP <aud=console token>: ath must bind the proof to the
	// token and the token's cnf.jkt must be this device key's jkt.
	if accessToken != "" {
		if tf := s.verifyDPoPAccessTokenBinding(ctx, accessToken, claims.ATH, key.JKT, key.AdminPrincipalID, now); tf != nil {
			return store.DeviceKey{}, "", tf
		}
	}

	// Server-issued nonce: required, single-use and time-limited (retryable).
	if claims.Nonce == "" {
		return store.DeviceKey{}, s.issueDPoPNonce(ctx), fault("CO_AUT208", "DPoP-Nonce is required")
	}
	consumed, nerr := s.st.ConsumeDPoPNonce(ctx, sha256Hex(claims.Nonce), now)
	if nerr != nil {
		return store.DeviceKey{}, "", internalFault("DPoP nonce lookup failed")
	}
	if !consumed {
		return store.DeviceKey{}, s.issueDPoPNonce(ctx), fault("CO_AUT208", "DPoP-Nonce is invalid, expired or already used")
	}

	fresh, uerr := s.st.UseNonce(ctx, "dpop_jti", jkt, sha256Hex(claims.JTI), now, now+2*dpopClockSkewSec)
	if uerr != nil {
		return store.DeviceKey{}, "", internalFault("DPoP replay cache write failed")
	}
	if !fresh {
		return store.DeviceKey{}, "", fault("CO_AUT206", "DPoP jti was already used")
	}
	return key, "", nil
}

// verifyDPoPAccessTokenBinding validates an Authorization: DPoP access token
// presented together with a DPoP device proof (RFC 9449). It mirrors
// oauth.VerifyAccessToken: ath must equal base64url(SHA-256(token))
// (constant-time), the token must be an unrevoked, unexpired access token of
// an unrevoked family with audience "console", and its cnf.jkt must equal the
// proof key's JWK thumbprint (the registered device key's jkt), owned by the
// same principal. Every failure is 401 CO_AUT206.
func (s *Service) verifyDPoPAccessTokenBinding(ctx context.Context, rawToken, ath, jkt, principalID string, now int64) *Fault {
	sum := sha256.Sum256([]byte(rawToken))
	wantATH := base64.RawURLEncoding.EncodeToString(sum[:])
	if ath == "" || !constantTimeEqual(ath, wantATH) {
		return fault("CO_AUT206", "DPoP ath does not match the access token")
	}
	invalid := fault("CO_AUT206", "Authorization: DPoP access token is not bound to this device key")
	tok, err := s.st.GetTokenByHash(ctx, sha256Hex(rawToken))
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return invalid
		}
		return internalFault("access token lookup failed")
	}
	if tok.TokenType != store.TokenTypeAccess || tok.RevokedAt != 0 || tok.ExpiresAt <= now {
		return invalid
	}
	if tok.FamilyID != "" {
		fam, ferr := s.st.GetTokenFamily(ctx, tok.FamilyID)
		if ferr != nil {
			if store.IsKind(ferr, store.KindNotFound) {
				return invalid
			}
			return internalFault("token family lookup failed")
		}
		if fam.RevokedAt != 0 || now >= fam.AbsoluteExpiresAt {
			return invalid
		}
	}
	if tok.Audience != "console" {
		return fault("CO_AUT206", "access token audience is not console")
	}
	if tok.CnfJKT == "" || !constantTimeEqual(tok.CnfJKT, jkt) {
		return fault("CO_AUT206", "DPoP proof key does not match the access token cnf.jkt binding")
	}
	if tok.PrincipalID != principalID {
		return invalid
	}
	return nil
}

// LoginDeviceKeyDPoP authenticates a Console administrator with a registered
// P-256 device key using a DPoP proof at POST /console/v0/auth/login. The
// second return value is a fresh DPoP-Nonce to send in the DPoP-Nonce response
// header when the client must retry (CO_AUT208).
func (s *Service) LoginDeviceKeyDPoP(ctx context.Context, proof string, r *http.Request) (*LoginResult, string, *Fault) {
	_, p, nonce, f := s.verifyDPoPDeviceKey(ctx, proof, r, "")
	if f != nil {
		return nil, nonce, f
	}
	res, cf := s.createSession(ctx, p, AuthMethodDeviceKeyDPoP, r)
	if cf != nil {
		return nil, "", cf
	}
	return res, "", nil
}

// AuthenticateDeviceKeyDPoP authenticates one Console request with a
// registered P-256 device key using a DPoP proof (the per-request device-key
// authentication for cookie-less clients). accessToken is the token of an
// optional Authorization: DPoP header ("" when the header is absent); when
// present it must be bound to the proof through ath and cnf.jkt. No session
// is fabricated: the returned SessionInfo has an empty ID, AuthMethod
// device_key_dpop and KeyID set to the authenticating device key's key_id. The
// second return value is a fresh DPoP-Nonce for a CO_AUT208 retry.
func (s *Service) AuthenticateDeviceKeyDPoP(ctx context.Context, proof, accessToken string, r *http.Request) (*SessionInfo, string, *Fault) {
	key, p, nonce, f := s.verifyDPoPDeviceKey(ctx, proof, r, accessToken)
	if f != nil {
		return nil, nonce, f
	}
	return newDeviceKeySession(key, p, AuthMethodDeviceKeyDPoP, s.nowUnix()), "", nil
}

// verifyDPoPDeviceKey verifies a device-key DPoP proof and returns the matched
// active device key and its active Console owner principal. It is shared by
// LoginDeviceKeyDPoP and AuthenticateDeviceKeyDPoP.
func (s *Service) verifyDPoPDeviceKey(ctx context.Context, proof string, r *http.Request, accessToken string) (store.DeviceKey, store.Principal, string, *Fault) {
	key, nonce, f := s.verifyDPoPDeviceProof(ctx, proof, r, accessToken)
	if f != nil {
		return store.DeviceKey{}, store.Principal{}, nonce, f
	}
	p, err := s.st.GetPrincipal(ctx, key.AdminPrincipalID)
	if err != nil || p.Status != "active" || !p.IsConsoleAdmin || p.Kind != "owner" {
		return store.DeviceKey{}, store.Principal{}, "", fault("CO_AUT206", "device key principal is not an active Console administrator")
	}
	now := s.nowUnix()
	if terr := s.st.TouchDeviceKey(ctx, key.ID, now); terr != nil {
		return store.DeviceKey{}, store.Principal{}, "", internalFault("device key touch failed")
	}
	bucket := lockoutBucket(authKindLogin, p.ID, s.ipHash(r))
	s.clearFailures(ctx, authKindLogin, bucket)
	return key, p, "", nil
}
