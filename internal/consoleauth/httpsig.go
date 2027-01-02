package consoleauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"math/big"
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/store"
)

// Signature-Input / Signature header names (RFC 9421).
const (
	signatureInputHeader = "Signature-Input"
	signatureHeader      = "Signature"
	contentDigestHeader  = "Content-Digest"
)

// signatureCoveredAllowed is the closed set of covered component identifiers
// an RFC 9421 Console device-key signature may cover.
var signatureCoveredAllowed = map[string]bool{
	"@method":        true,
	"@authority":     true,
	"@path":          true,
	"@query":         true,
	"content-digest": true,
	"authorization":  true,
}

// parseSignatureInput parses the first signature of a Signature-Input header:
// label=("<comp>" ...);created=...;nonce="...";keyid="...";alg="...";tag="...".
// It returns the exact inner-list text and parameter suffix (needed to rebuild
// the "@signature-params" line byte for byte), the covered component names,
// and the parsed parameters.
func parseSignatureInput(header string) (label, compsText, paramsText string, comps []string, params map[string]string, ok bool) {
	first := firstTopLevelItem(header)
	if first == "" {
		return "", "", "", nil, nil, false
	}
	eq := strings.IndexByte(first, '=')
	if eq <= 0 {
		return "", "", "", nil, nil, false
	}
	label = strings.TrimSpace(first[:eq])
	rest := strings.TrimSpace(first[eq+1:])
	if !validSignatureLabel(label) || !strings.HasPrefix(rest, "(") {
		return "", "", "", nil, nil, false
	}
	// Find the closing parenthesis of the inner list, honouring quotes.
	closeIdx := -1
	inQuote := false
	for i := 1; i < len(rest); i++ {
		c := rest[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && c == ')' {
			closeIdx = i
			break
		}
	}
	if closeIdx < 0 {
		return "", "", "", nil, nil, false
	}
	compsText = rest[:closeIdx+1]
	paramsText = rest[closeIdx+1:]

	// Covered component identifiers: quoted tokens only.
	inner := compsText[1 : len(compsText)-1]
	for i := 0; i < len(inner); {
		switch inner[i] {
		case ' ', '\t':
			i++
		case '"':
			end := i + 1
			for end < len(inner) && inner[end] != '"' {
				end++
			}
			if end >= len(inner) {
				return "", "", "", nil, nil, false
			}
			name := inner[i+1 : end]
			if name == "" || len(name) > 64 {
				return "", "", "", nil, nil, false
			}
			comps = append(comps, strings.ToLower(name))
			i = end + 1
		default:
			return "", "", "", nil, nil, false
		}
	}
	params = map[string]string{}
	if paramsText != "" {
		if paramsText[0] != ';' {
			return "", "", "", nil, nil, false
		}
		for _, part := range strings.Split(paramsText[1:], ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			peq := strings.IndexByte(part, '=')
			if peq <= 0 {
				return "", "", "", nil, nil, false
			}
			key := strings.ToLower(strings.TrimSpace(part[:peq]))
			val := strings.TrimSpace(part[peq+1:])
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			if _, dup := params[key]; dup {
				return "", "", "", nil, nil, false
			}
			params[key] = val
		}
	}
	return label, compsText, paramsText, comps, params, true
}

// firstTopLevelItem returns the first comma-separated item of a dictionary-like
// header, ignoring commas inside quoted strings, parentheses and byte
// sequences.
func firstTopLevelItem(header string) string {
	h := strings.TrimSpace(header)
	inQuote := false
	depth := 0
	inBytes := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
		case c == ':' && depth == 0:
			inBytes = !inBytes
		case c == ',' && depth == 0 && !inBytes:
			return strings.TrimSpace(h[:i])
		}
	}
	return h
}

func validSignatureLabel(label string) bool {
	if label == "" || len(label) > 64 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// parseSignatureValue extracts the byte sequence of label from a Signature
// header: label=:base64:.
func parseSignatureValue(header, wantLabel string) ([]byte, bool) {
	for _, item := range splitTopLevel(header) {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			continue
		}
		if strings.TrimSpace(item[:eq]) != wantLabel {
			continue
		}
		val := strings.TrimSpace(item[eq+1:])
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return nil, false
		}
		raw, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
		if err != nil {
			return nil, false
		}
		return raw, true
	}
	return nil, false
}

// splitTopLevel splits a comma-separated header value while ignoring commas in
// quoted strings, parentheses and byte sequences.
func splitTopLevel(header string) []string {
	var out []string
	inQuote, inBytes := false, false
	depth, start := 0, 0
	for i := 0; i < len(header); i++ {
		c := header[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
		case c == ':' && depth == 0:
			inBytes = !inBytes
		case c == ',' && depth == 0 && !inBytes:
			out = append(out, strings.TrimSpace(header[start:i]))
			start = i + 1
		}
	}
	out = append(out, strings.TrimSpace(header[start:]))
	return out
}

// verifyContentDigest checks the RFC 9530 sha-256 member of Content-Digest
// against body.
func verifyContentDigest(header string, body []byte) bool {
	sum := sha256.Sum256(body)
	want := base64.StdEncoding.EncodeToString(sum[:])
	for _, item := range strings.Split(header, ",") {
		item = strings.TrimSpace(item)
		if !strings.HasPrefix(item, "sha-256=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(item, "sha-256="))
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return false
		}
		got := val[1 : len(val)-1]
		return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
	}
	return false
}

// componentValue derives the RFC 9421 signature base value for one covered
// component identifier.
func componentValue(name string, r *http.Request, body []byte) (string, bool) {
	switch name {
	case "@method":
		return r.Method, true
	case "@authority":
		if r.Host == "" {
			return "", false
		}
		return r.Host, true
	case "@path":
		p := r.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		return p, true
	case "@query":
		if r.URL.RawQuery == "" {
			return "", false
		}
		return "?" + r.URL.RawQuery, true
	case "content-digest":
		v := r.Header.Get(contentDigestHeader)
		if v == "" {
			return "", false
		}
		return v, true
	case "authorization":
		v := r.Header.Get("Authorization")
		if v == "" {
			return "", false
		}
		return v, true
	default:
		return "", false
	}
}

// verifyDeviceKeyRFC9421 verifies the RFC 9421 device-key signature on r over
// body and returns the authenticating device key and its principal. It is the
// shared verification for LoginDeviceKeyRFC9421 (session login) and
// AuthenticateDeviceKeyRFC9421 (per-request authentication).
func (s *Service) verifyDeviceKeyRFC9421(ctx context.Context, r *http.Request, body []byte) (store.DeviceKey, store.Principal, *Fault) {
	inputHeader := r.Header.Get(signatureInputHeader)
	sigHeader := r.Header.Get(signatureHeader)
	if inputHeader == "" || sigHeader == "" {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "Signature-Input and Signature headers are required")
	}
	label, compsText, paramsText, comps, params, ok := parseSignatureInput(inputHeader)
	if !ok {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "Signature-Input is malformed")
	}
	sig, ok := parseSignatureValue(sigHeader, label)
	if !ok {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "Signature is missing or malformed")
	}
	// Raw r||s 64 bytes only: any DER-encoded signature has a different length.
	if len(sig) != 64 {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature must be raw r||s (64 bytes); DER is rejected")
	}

	alg := params["alg"]
	if alg != AlgDeviceRFC9421 {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature alg must be ecdsa-p256-sha256")
	}
	tag := params["tag"]
	if tag != RFC9421TagConsole {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature tag must be suzume-console")
	}
	keyID := params["keyid"]
	if keyID == "" {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature keyid is required")
	}
	nonce := params["nonce"]
	if len(nonce) < 16 || len(nonce) > 512 {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature nonce must be at least 16 bytes")
	}
	createdRaw := params["created"]
	created, cerr := strconv.ParseInt(createdRaw, 10, 64)
	if cerr != nil || createdRaw == "" {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature created is required")
	}
	now := s.nowUnix()
	if created < now-httpSigClockSkewSec || created > now+httpSigClockSkewSec {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature created is outside the allowed ±60 seconds")
	}

	// Mandatory covered components.
	covered := map[string]bool{}
	for _, c := range comps {
		if !signatureCoveredAllowed[c] {
			return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "unsupported covered component")
		}
		if covered[c] {
			return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "duplicate covered component")
		}
		covered[c] = true
	}
	if !covered["@method"] || !covered["@authority"] || !covered["@path"] {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "@method, @authority and @path must be covered")
	}
	if r.URL.RawQuery != "" && !covered["@query"] {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "@query must be covered when the request has a query")
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" && !covered["authorization"] {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "authorization must be covered when an Authorization header is present")
	}
	if len(body) > 0 {
		if !covered["content-digest"] {
			return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "content-digest must be covered when a body is present")
		}
		if !verifyContentDigest(r.Header.Get(contentDigestHeader), body) {
			return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "Content-Digest does not match the request body")
		}
	}

	key, kerr := s.st.GetDeviceKeyByKeyID(ctx, keyID)
	if kerr != nil {
		if store.IsKind(kerr, store.KindNotFound) {
			return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "device key is not registered")
		}
		return store.DeviceKey{}, store.Principal{}, internalFault("device key lookup failed")
	}
	if key.Status != "active" || key.Alg != AlgDeviceRFC9421 {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "device key is not active or not an ecdsa-p256-sha256 key")
	}
	pub, pok := p256PublicKeyFromSPKI(key.PublicKey)
	if !pok {
		// Ed25519 and every non-P-256 key are refused for device signatures.
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "device key must be an ECDSA P-256 key")
	}

	bucket := lockoutBucket(authKindLogin, key.AdminPrincipalID, s.ipHash(r))
	if f := s.checkLockout(ctx, authKindLogin, bucket); f != nil {
		return store.DeviceKey{}, store.Principal{}, f
	}

	// Rebuild the RFC 9421 signature base byte for byte.
	var base strings.Builder
	for _, name := range comps {
		val, vok := componentValue(name, r, body)
		if !vok {
			s.recordFailure(ctx, authKindLogin, bucket)
			return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "covered component has no value")
		}
		base.WriteString(`"` + name + `": ` + val + "\n")
	}
	base.WriteString(`"@signature-params": ` + compsText + paramsText)
	digest := sha256.Sum256([]byte(base.String()))
	rr := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], rr, ss) {
		s.recordFailure(ctx, authKindLogin, bucket)
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "HTTP signature verification failed")
	}

	// Single-use nonce (≥16 bytes) and single-use app-supplied keyid replay
	// window. The nonce is recorded under the key id.
	fresh, uerr := s.st.UseNonce(ctx, "http_sig_nonce", keyID, sha256Hex(nonce), now, now+2*httpSigClockSkewSec)
	if uerr != nil {
		return store.DeviceKey{}, store.Principal{}, internalFault("signature nonce cache write failed")
	}
	if !fresh {
		s.recordFailure(ctx, authKindLogin, bucket)
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "signature nonce was already used")
	}

	p, perr := s.st.GetPrincipal(ctx, key.AdminPrincipalID)
	if perr != nil || p.Status != "active" || !p.IsConsoleAdmin || p.Kind != "owner" {
		return store.DeviceKey{}, store.Principal{}, fault("CO_AUT207", "device key principal is not an active Console administrator")
	}
	if terr := s.st.TouchDeviceKey(ctx, key.ID, now); terr != nil {
		return store.DeviceKey{}, store.Principal{}, internalFault("device key touch failed")
	}
	s.clearFailures(ctx, authKindLogin, bucket)
	return key, p, nil
}

// LoginDeviceKeyRFC9421 authenticates a Console administrator with a
// registered P-256 device key using an RFC 9421 HTTP Message Signature:
// ecdsa-p256-sha256 only, tag "suzume-console" only (the SNP "suzume-node" tag
// and Ed25519 keys are rejected), raw r||s 64-byte signatures only (DER is
// rejected), mandatory @method/@authority/@path (+@query when present,
// +content-digest when a body is present, +authorization when an Authorization
// header is present), created ±60 s and a single-use nonce of at least 16
// bytes. Every failure is 401 CO_AUT207.
func (s *Service) LoginDeviceKeyRFC9421(ctx context.Context, r *http.Request, body []byte) (*LoginResult, *Fault) {
	_, p, f := s.verifyDeviceKeyRFC9421(ctx, r, body)
	if f != nil {
		return nil, f
	}
	res, cf := s.createSession(ctx, p, AuthMethodDeviceKeyRFC9421, r)
	if cf != nil {
		return nil, cf
	}
	return res, nil
}

// AuthenticateDeviceKeyRFC9421 authenticates one Console request with a
// registered P-256 device key using an RFC 9421 HTTP Message Signature (the
// per-request device-key authentication for cookie-less clients). It verifies
// exactly the same things as LoginDeviceKeyRFC9421, but fabricates no session:
// no console_sessions row and no Set-Cookie. The returned SessionInfo has an
// empty ID, AuthMethod device_key_rfc9421 and KeyID set to the authenticating
// device key's key_id. Every failure is 401 CO_AUT207 (429 CO_AUT501 on
// lockout).
func (s *Service) AuthenticateDeviceKeyRFC9421(ctx context.Context, r *http.Request, body []byte) (*SessionInfo, *Fault) {
	key, p, f := s.verifyDeviceKeyRFC9421(ctx, r, body)
	if f != nil {
		return nil, f
	}
	return newDeviceKeySession(key, p, AuthMethodDeviceKeyRFC9421, s.nowUnix()), nil
}

// newDeviceKeySession builds the ephemeral SessionInfo of a per-request
// device-key authentication. No console_sessions row exists for it.
func newDeviceKeySession(key store.DeviceKey, p store.Principal, authMethod string, now int64) *SessionInfo {
	return &SessionInfo{
		ID:            "",
		PrincipalID:   p.ID,
		AuthMethod:    authMethod,
		KeyID:         key.KeyID,
		CreatedAt:     now,
		LastSeenAt:    now,
		IdleExpiresAt: 0,
		MaxExpiresAt:  0,
	}
}
