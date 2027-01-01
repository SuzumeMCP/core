package snp

import (
	"crypto/ecdsa"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
)

// SNP v0.2.0 §4 HTTP Message Signatures (RFC 9421) and §1.5 #8 mandatory
// component enforcement.
const (
	// HeaderSignatureInput is the RFC 9421 Signature-Input field.
	HeaderSignatureInput = "Signature-Input"
	// HeaderSignature is the RFC 9421 Signature field.
	HeaderSignature = "Signature"
	// SignatureAlgP256SHA256 is the only accepted algorithm (raw r||s 64 B).
	SignatureAlgP256SHA256 = "ecdsa-p256-sha256"
	// SignatureTagSuzumeNode is the only accepted tag on /node/v0.
	SignatureTagSuzumeNode = "suzume-node"
	// MaxClockSkewSeconds is the allowed created skew (±60 s).
	MaxClockSkewSeconds int64 = 60
	// MinNonceBytes is the minimum decoded nonce size (16 random bytes).
	MinNonceBytes = 16
	// MaxNonceChars is the maximum nonce string length (RFC 9421 parameter).
	MaxNonceChars = 128
)

// Component is one covered component of a signature. Name is the lowercased
// component identifier; Raw is the exact identifier text as serialized in
// Signature-Input (including any parameters, e.g. `"signature";req;key="sig1"`).
type Component struct {
	Name string
	Raw  string
}

// ParsedSignature is one labeled signature from Signature-Input.
type ParsedSignature struct {
	Label      string
	CompsText  string // exact "(...)" inner-list text
	ParamsText string // exact ";created=..." parameter text
	Comps      []Component
	Created    int64
	Nonce      string
	KeyID      string
	Alg        string
	Tag        string
}

// RequestAuth carries the trust material for request signature verification.
type RequestAuth struct {
	Now time.Time
	// ExpectedAuthority is the configured base_url authority (host[:port]).
	// When non-empty, the request Host and covered @authority must match it.
	ExpectedAuthority string
	// KeyID is the expected key id (RFC 7638 thumbprint of PublicKey). The
	// signature's keyid parameter must equal it.
	KeyID string
	// PublicKey is the ECDSA P-256 key bound to KeyID.
	PublicKey *ecdsa.PublicKey
}

// Request covered component vocabulary (SNP v0.2.0 §4 request row).
var requestComponents = map[string]bool{
	"@method": true, "@authority": true, "@path": true, "@query": true,
	"content-digest": true, "content-type": true, "content-range": true,
	"node-range": true, "range": true, "node-protocol": true, "node-e2ee": true,
	"node-frame-seq": true, "node-frame-meta": true,
}

// Response covered component vocabulary (SNP v0.2.0 §4 response row) plus
// the request-signature binding component.
var responseComponents = map[string]bool{
	"@status": true, "content-digest": true, "content-type": true,
	"content-range": true, "retry-after": true, "location": true,
	"node-protocol": true, "node-e2ee": true, "node-range": true,
	"node-offset": true,
}

// ResponseBinding names the request signature a response is bound to
// ("signature";req;key="<Label>").
type ResponseBinding struct {
	Label     string
	Signature []byte
}

// ---------------------------------------------------------------- parsing

// splitTopLevel splits a comma-separated structured-field header value while
// ignoring commas inside quoted strings, parentheses and byte sequences.
func splitTopLevel(header string) []string {
	var out []string
	inQuote, inBytes := false, false
	depth, start := 0, 0
	for i := 0; i < len(header); i++ {
		c := header[i]
		switch {
		case c == '"' && !inBytes:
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

func validLabel(label string) bool {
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

// parseSFString parses a structured-field string starting at s[0]=='"' and
// returns the unescaped value and the rest after the closing quote.
func parseSFString(s string) (string, string, bool) {
	if len(s) == 0 || s[0] != '"' {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			if i+1 >= len(s) {
				return "", "", false
			}
			i++
			if s[i] != '"' && s[i] != '\\' {
				return "", "", false
			}
			b.WriteByte(s[i])
		case '"':
			return b.String(), s[i+1:], true
		default:
			if c < 0x20 || c > 0x7e {
				return "", "", false
			}
			b.WriteByte(c)
		}
	}
	return "", "", false
}

func sfString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// splitParams splits ";k=v;k2=v2" on semicolons outside quoted strings.
func splitParams(s string) []string {
	var out []string
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && inQuote && i+1 < len(s):
			i++
		case c == '"':
			inQuote = !inQuote
		case c == ';' && !inQuote:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// parseInnerList parses `("<comp>";params ...)` into Components and returns
// the closing-paren index relative to rest.
func parseInnerList(rest string) ([]Component, int, bool) {
	if len(rest) == 0 || rest[0] != '(' {
		return nil, 0, false
	}
	var comps []Component
	i := 1
	for {
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
			i++
		}
		if i >= len(rest) {
			return nil, 0, false
		}
		if rest[i] == ')' {
			return comps, i, true
		}
		if rest[i] != '"' {
			return nil, 0, false
		}
		start := i
		val, after, ok := parseSFString(rest[i:])
		if !ok {
			return nil, 0, false
		}
		i = len(rest) - len(after)
		// Optional component parameters (e.g. ;req;key="sig1").
		for i < len(rest) && rest[i] == ';' {
			// Consume a parameter token up to the next ';', space or ')'.
			j := i + 1
			inQuote := false
			for j < len(rest) {
				c := rest[j]
				if inQuote {
					if c == '\\' && j+1 < len(rest) {
						j++
					} else if c == '"' {
						inQuote = false
					}
					j++
					continue
				}
				if c == '"' {
					inQuote = true
					j++
					continue
				}
				if c == ';' || c == ' ' || c == '\t' || c == ')' {
					break
				}
				j++
			}
			i = j
		}
		if i > len(rest) {
			return nil, 0, false
		}
		raw := strings.TrimSpace(rest[start:i])
		if val == "" || len(val) > 64 {
			return nil, 0, false
		}
		comps = append(comps, Component{Name: strings.ToLower(val), Raw: raw})
		if i >= len(rest) {
			return nil, 0, false
		}
		if rest[i] == ')' {
			return comps, i, true
		}
		if rest[i] != ' ' && rest[i] != '\t' {
			return nil, 0, false
		}
	}
}

// ParsedSignatureInput is the parsed Signature-Input field.
type ParsedSignatureInput struct {
	Signatures []ParsedSignature
}

// ParseSignatureInput parses a Signature-Input header into its labeled
// signatures. Parameter and inner-list syntax is validated strictly: unknown
// or duplicate parameters, missing created/nonce/keyid/alg/tag and malformed
// components are rejected.
func ParseSignatureInput(header string) (*ParsedSignatureInput, *errors.Error) {
	if strings.TrimSpace(header) == "" {
		return nil, npErr("NP_AUT201", "Signature-Input header is required")
	}
	out := &ParsedSignatureInput{}
	seenLabels := map[string]bool{}
	for _, item := range splitTopLevel(header) {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return nil, npErr("NP_AUT202", "Signature-Input is malformed")
		}
		label := strings.TrimSpace(item[:eq])
		rest := strings.TrimSpace(item[eq+1:])
		if !validLabel(label) || seenLabels[label] {
			return nil, npErr("NP_AUT202", "Signature-Input label is invalid or duplicated")
		}
		seenLabels[label] = true
		comps, closeIdx, ok := parseInnerList(rest)
		if !ok {
			return nil, npErr("NP_AUT202", "Signature-Input inner list is malformed")
		}
		compsText := rest[:closeIdx+1]
		paramsText := rest[closeIdx+1:]
		sig := ParsedSignature{Label: label, CompsText: compsText, ParamsText: paramsText, Comps: comps}
		if paramsText != "" {
			if paramsText[0] != ';' {
				return nil, npErr("NP_AUT202", "Signature-Input parameters are malformed")
			}
			seen := map[string]bool{}
			for _, part := range splitParams(paramsText[1:]) {
				if part == "" {
					return nil, npErr("NP_AUT202", "Signature-Input has an empty parameter")
				}
				peq := strings.IndexByte(part, '=')
				if peq <= 0 {
					return nil, npErr("NP_AUT202", "Signature-Input parameter is malformed")
				}
				key := strings.ToLower(strings.TrimSpace(part[:peq]))
				val := strings.TrimSpace(part[peq+1:])
				if seen[key] {
					return nil, npErr("NP_AUT202", "Signature-Input parameter is duplicated")
				}
				seen[key] = true
				switch key {
				case "created":
					n, err := strconv.ParseInt(val, 10, 64)
					if err != nil || n <= 0 || strings.HasPrefix(val, "+") {
						return nil, npErr("NP_AUT202", "Signature-Input created is not an integer")
					}
					sig.Created = n
				case "nonce", "keyid", "alg", "tag":
					str, after, sok := parseSFString(val)
					if !sok || after != "" {
						return nil, npErr("NP_AUT202", "Signature-Input "+key+" must be a string")
					}
					switch key {
					case "nonce":
						sig.Nonce = str
					case "keyid":
						sig.KeyID = str
					case "alg":
						sig.Alg = str
					case "tag":
						sig.Tag = str
					}
				default:
					return nil, npErr("NP_AUT202", "Signature-Input has an unknown parameter")
				}
			}
		}
		out.Signatures = append(out.Signatures, sig)
	}
	if len(out.Signatures) == 0 {
		return nil, npErr("NP_AUT201", "Signature-Input header is required")
	}
	return out, nil
}

// ParseSignatureHeader parses the Signature header dictionary
// (label=:base64:) into raw signature bytes by label.
func ParseSignatureHeader(header string) (map[string][]byte, *errors.Error) {
	if strings.TrimSpace(header) == "" {
		return nil, npErr("NP_AUT201", "Signature header is required")
	}
	out := map[string][]byte{}
	for _, item := range splitTopLevel(header) {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return nil, npErr("NP_AUT202", "Signature header is malformed")
		}
		label := strings.TrimSpace(item[:eq])
		val := strings.TrimSpace(item[eq+1:])
		if !validLabel(label) {
			return nil, npErr("NP_AUT202", "Signature label is invalid")
		}
		if _, dup := out[label]; dup {
			return nil, npErr("NP_AUT202", "Signature label is duplicated")
		}
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return nil, npErr("NP_AUT202", "Signature value is not a byte sequence")
		}
		raw, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
		if err != nil {
			return nil, npErr("NP_AUT202", "Signature value is not valid base64")
		}
		out[label] = raw
	}
	return out, nil
}

// validNonce checks the SNP nonce parameter: unpadded base64url (or any
// ASCII token), at most 128 characters and at least 16 decoded bytes.
func validNonce(nonce string) bool {
	if len(nonce) == 0 || len(nonce) > MaxNonceChars {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		return false
	}
	return len(b) >= MinNonceBytes
}

func checkParams(sig ParsedSignature, keyID string) *errors.Error {
	if sig.Alg != SignatureAlgP256SHA256 {
		return npErr("NP_AUT202", "signature alg must be ecdsa-p256-sha256")
	}
	if sig.Tag != SignatureTagSuzumeNode {
		return npErr("NP_AUT202", "signature tag must be suzume-node")
	}
	if sig.KeyID == "" || len(sig.KeyID) > 256 {
		return npErr("NP_AUT201", "signature keyid is required")
	}
	if keyID != "" && sig.KeyID != keyID {
		return npErr("NP_AUT202", "signature keyid does not match the node key")
	}
	if !validNonce(sig.Nonce) {
		return npErr("NP_AUT202", "signature nonce must be unpadded base64url of at least 16 bytes")
	}
	if sig.Created <= 0 {
		return npErr("NP_AUT202", "signature created is required")
	}
	return nil
}

func checkClock(created int64, now time.Time) *errors.Error {
	skew := now.Unix() - created
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxClockSkewSeconds {
		e := npErr("NP_AUT204", "signature created is outside the allowed ±60 seconds")
		return e.WithServerTime(now.UTC().Format(time.RFC3339))
	}
	return nil
}

// coveredUnique validates the covered components against allowed, rejects
// unknown components, duplicates and components carrying parameters, and
// returns the set of covered names.
func coveredUnique(comps []Component, allowed map[string]bool, allowBinding bool) (map[string]bool, *errors.Error) {
	covered := make(map[string]bool, len(comps))
	for _, c := range comps {
		if c.Name == "signature" {
			if !allowBinding || !strings.HasPrefix(c.Raw, `"signature";req;key="`) {
				return nil, npErr("NP_AUT202", "unsupported covered component")
			}
			continue
		}
		if !allowed[c.Name] {
			return nil, npErr("NP_AUT202", "unknown covered component")
		}
		if c.Raw != `"`+c.Name+`"` {
			return nil, npErr("NP_AUT202", "covered component parameters are not supported")
		}
		if covered[c.Name] {
			return nil, npErr("NP_AUT202", "duplicate covered component")
		}
		covered[c.Name] = true
	}
	return covered, nil
}

// fieldComponentValue returns the covered HTTP field value for name, joining
// repeated fields with ", " (RFC 9421 §2.1).
func fieldComponentValue(h http.Header, name string) (string, bool) {
	vals := h.Values(name)
	if len(vals) == 0 {
		return "", false
	}
	clean := make([]string, 0, len(vals))
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			return "", false
		}
		clean = append(clean, v)
	}
	return strings.Join(clean, ", "), true
}

// requestComponentValue derives the RFC 9421 signature-base value for a
// request component identifier.
func requestComponentValue(r *http.Request, name string) (string, bool) {
	switch name {
	case "@method":
		if r.Method == "" {
			return "", false
		}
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
	default:
		if !requestComponents[name] {
			return "", false
		}
		return fieldComponentValue(r.Header, name)
	}
}

// VerifyRequestSignature verifies one parsed request signature against pub
// and enforces every SNP v0.2.0 rule: alg/tag/keyid/nonce/created, mandatory
// covered components (missing, duplicate, unknown and parameterized
// components are rejected), @query when a query is present, Content-Digest
// when a body or the header is present, ±60 s clock skew (NP_AUT204 with
// server_time) and the raw 64-byte r||s signature itself. Nonce replay is
// checked separately by CheckNonce after the signature authenticates.
func VerifyRequestSignature(r *http.Request, body []byte, sig ParsedSignature, sigBytes []byte, auth RequestAuth) *errors.Error {
	return verifyRequestSignatureWith(r, len(body) > 0, func(header string) *errors.Error {
		return VerifyContentDigest(header, body)
	}, sig, sigBytes, auth)
}

// verifyRequestSignatureWith is the shared core of request signature
// verification. hasBody says whether the request carried a body; checkDigest
// enforces the Content-Digest header against it (from the buffered bytes or a
// precomputed streamed SHA-256).
func verifyRequestSignatureWith(r *http.Request, hasBody bool, checkDigest func(header string) *errors.Error, sig ParsedSignature, sigBytes []byte, auth RequestAuth) *errors.Error {
	if r == nil || auth.PublicKey == nil {
		return npErr("NP_AUT201", "signature verification key is unavailable")
	}
	if e := checkParams(sig, auth.KeyID); e != nil {
		return e
	}
	covered, e := coveredUnique(sig.Comps, requestComponents, false)
	if e != nil {
		return e
	}
	if !covered["@method"] || !covered["@authority"] || !covered["@path"] {
		return npErr("NP_AUT202", "@method, @authority and @path must all be covered")
	}
	if r.URL.RawQuery != "" && !covered["@query"] {
		return npErr("NP_AUT202", "@query must be covered when the request has a query")
	}
	// @authority must equal the request Host and the configured authority.
	if auth.ExpectedAuthority != "" && !strings.EqualFold(r.Host, auth.ExpectedAuthority) {
		return npErr("NP_AUT202", "@authority does not match the configured base_url authority")
	}
	digestHeader := strings.TrimSpace(r.Header.Get(HeaderContentDigest))
	if hasBody || digestHeader != "" {
		if !covered["content-digest"] {
			return npErr("NP_AUT202", "content-digest must be covered when a body or Content-Digest is present")
		}
		if e := checkDigest(digestHeader); e != nil {
			return e
		}
	}
	if e := checkClock(sig.Created, auth.Now); e != nil {
		return e
	}
	// Every covered component must have a value.
	for _, c := range sig.Comps {
		if _, ok := requestComponentValue(r, c.Name); !ok {
			return npErr("NP_AUT202", "covered component has no value: "+c.Name)
		}
	}
	base, e := buildRequestBase(r, sig)
	if e != nil {
		return e
	}
	if !svcrypto.VerifyP256Raw(auth.PublicKey, []byte(base), sigBytes) {
		return npErr("NP_AUT202", "HTTP signature verification failed")
	}
	return nil
}

// buildRequestBase assembles the RFC 9421 signature base of a verified
// request signature.
func buildRequestBase(r *http.Request, sig ParsedSignature) (string, *errors.Error) {
	var b strings.Builder
	for _, c := range sig.Comps {
		val, ok := requestComponentValue(r, c.Name)
		if !ok {
			return "", npErr("NP_AUT202", "covered component has no value: "+c.Name)
		}
		b.WriteString(c.Raw)
		b.WriteString(": ")
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(sig.CompsText)
	b.WriteString(sig.ParamsText)
	return b.String(), nil
}

// SignedRequest is the result of authenticating a single-signature request.
type SignedRequest struct {
	Label     string
	KeyID     string
	Nonce     string
	Created   int64
	Signature []byte
	Comps     []Component
}

// VerifyRequest authenticates a request signed with exactly one signature
// (label "sig1" when present, otherwise the only label). keyFor looks up the
// public key and expected keyid for a keyid parameter; a nil key means the
// keyid is unknown (NP_AUT201). It does not check nonce replay: the caller
// records the returned nonce with CheckNonce after authentication.
func VerifyRequest(r *http.Request, body []byte, now time.Time, expectedAuthority string, keyFor func(r *http.Request, keyID string) (*ecdsa.PublicKey, *errors.Error)) (*SignedRequest, *errors.Error) {
	return verifyRequest(r, len(body) > 0, func(header string) *errors.Error {
		return VerifyContentDigest(header, body)
	}, now, expectedAuthority, keyFor)
}

// VerifyRequestDigest authenticates a request whose body was consumed as a
// stream: bodySHA256 is the SHA-256 of the exact wire body and hasBody says
// whether a body was present. Every other rule is identical to VerifyRequest
// (RFC 9421 components, Content-Digest against the streamed digest, clock
// skew, raw r||s). The caller still records the nonce with CheckNonce and
// calls AcceptNodeProtocol after this succeeds.
func VerifyRequestDigest(r *http.Request, bodySHA256 []byte, hasBody bool, now time.Time, expectedAuthority string, keyFor func(r *http.Request, keyID string) (*ecdsa.PublicKey, *errors.Error)) (*SignedRequest, *errors.Error) {
	return verifyRequest(r, hasBody, func(header string) *errors.Error {
		return VerifyContentDigestSum(header, bodySHA256)
	}, now, expectedAuthority, keyFor)
}

func verifyRequest(r *http.Request, hasBody bool, checkDigest func(header string) *errors.Error, now time.Time, expectedAuthority string, keyFor func(r *http.Request, keyID string) (*ecdsa.PublicKey, *errors.Error)) (*SignedRequest, *errors.Error) {
	input, e := ParseSignatureInput(r.Header.Get(HeaderSignatureInput))
	if e != nil {
		return nil, e
	}
	sigs, e := ParseSignatureHeader(r.Header.Get(HeaderSignature))
	if e != nil {
		return nil, e
	}
	if len(input.Signatures) != 1 {
		return nil, npErr("NP_AUT202", "exactly one signature is required")
	}
	sig := input.Signatures[0]
	if sig.Label != "sig1" {
		return nil, npErr("NP_AUT202", "request signature label must be sig1")
	}
	if len(sigs) != 1 {
		return nil, npErr("NP_AUT202", "Signature header entries do not match Signature-Input")
	}
	sigBytes, ok := sigs[sig.Label]
	if !ok {
		return nil, npErr("NP_AUT202", "Signature value for sig1 is missing")
	}
	if len(sigBytes) != 64 {
		return nil, npErr("NP_AUT202", "signature must be raw r||s (64 bytes); DER is rejected")
	}
	if e := checkParams(sig, ""); e != nil {
		return nil, e
	}
	pub, ke := keyFor(r, sig.KeyID)
	if ke != nil {
		return nil, ke
	}
	if pub == nil {
		return nil, npErr("NP_AUT201", "keyid is not bound to an approved node")
	}
	if e := verifyRequestSignatureWith(r, hasBody, checkDigest, sig, sigBytes, RequestAuth{
		Now: now, ExpectedAuthority: expectedAuthority, KeyID: sig.KeyID, PublicKey: pub,
	}); e != nil {
		return nil, e
	}
	return &SignedRequest{
		Label: sig.Label, KeyID: sig.KeyID, Nonce: sig.Nonce, Created: sig.Created,
		Signature: sigBytes, Comps: sig.Comps,
	}, nil
}

// ---------------------------------------------------------------- signing

func requestCoveredNames(r *http.Request, body []byte) []string {
	names := []string{"@method", "@authority", "@path"}
	if r.URL.RawQuery != "" {
		names = append(names, "@query")
	}
	if r.Header.Get(HeaderContentDigest) != "" || len(body) > 0 {
		names = append(names, "content-digest")
	}
	for _, h := range []string{"content-type", "content-range", "node-range", "range", "node-protocol", "node-e2ee", "node-frame-seq", "node-frame-meta"} {
		if r.Header.Get(h) != "" {
			names = append(names, h)
		}
	}
	return names
}

func addSignatureHeader(h http.Header, header, item string, sigValue string) *errors.Error {
	prev := h.Get(header)
	if prev == "" {
		h.Set(header, item)
		return nil
	}
	// Labels must be unique across the combined field.
	for _, existing := range splitTopLevel(prev) {
		eq := strings.IndexByte(existing, '=')
		if eq > 0 && strings.TrimSpace(existing[:eq]) == strings.SplitN(item, "=", 2)[0] {
			return npErr("NP_TRN107", "signature label is already present")
		}
	}
	h.Set(header, prev+", "+item)
	return nil
}

// SignRequest signs r (with body) using RFC 9421 ecdsa-p256-sha256 / raw
// r||s / tag suzume-node, covering every SNP v0.2.0 request component that is
// present and setting Content-Digest when a body is supplied. When nonce is
// empty a fresh 32-byte nonce is generated.
func SignRequest(r *http.Request, body []byte, label, keyID string, priv *ecdsa.PrivateKey, now time.Time, nonce string) *errors.Error {
	if r == nil || priv == nil || keyID == "" || !validLabel(label) {
		return npErr("NP_SYS803", "cannot sign request: missing key or label")
	}
	if nonce == "" {
		n, err := platform.NewNonce(32)
		if err != nil {
			return npErr("NP_SYS803", "cannot generate nonce")
		}
		nonce = n
	}
	if (len(body) > 0 || r.Method == http.MethodPost || r.Method == http.MethodPut) && r.Header.Get(HeaderContentDigest) == "" {
		r.Header.Set(HeaderContentDigest, ContentDigestSHA256(body))
	}
	names := requestCoveredNames(r, body)
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = `"` + n + `"`
	}
	compsText := "(" + strings.Join(parts, " ") + ")"
	paramsText := ";created=" + strconv.FormatInt(now.Unix(), 10) +
		";nonce=" + sfString(nonce) + ";keyid=" + sfString(keyID) +
		";alg=" + sfString(SignatureAlgP256SHA256) + ";tag=" + sfString(SignatureTagSuzumeNode)
	comps := make([]Component, len(names))
	for i, n := range names {
		comps[i] = Component{Name: n, Raw: `"` + n + `"`}
	}
	sig := ParsedSignature{Label: label, CompsText: compsText, ParamsText: paramsText, Comps: comps}
	base, e := buildRequestBase(r, sig)
	if e != nil {
		return e
	}
	raw, err := svcrypto.SignP256Raw(priv, []byte(base))
	if err != nil {
		return npErr("NP_SYS803", "cannot sign request")
	}
	if e := addSignatureHeader(r.Header, HeaderSignatureInput, label+"="+compsText+paramsText, ""); e != nil {
		return e
	}
	if e := addSignatureHeader(r.Header, HeaderSignature, label+"=:"+base64.StdEncoding.EncodeToString(raw)+":", ""); e != nil {
		return e
	}
	return nil
}

// ---------------------------------------------------------------- responses

// ResponseSignInput configures SignResponse.
type ResponseSignInput struct {
	Status      int
	Body        []byte
	ServerKeyID string
	ServerKey   *ecdsa.PrivateKey
	// Request is the request signature the response binds through
	// "signature";req;key="sig1". It is nil only for the POST /pair 201
	// response to an unsigned request.
	Request *ResponseBinding
	Now     time.Time
	Nonce   string
}

func responseCoveredComponents(h http.Header, status int, req *ResponseBinding) []Component {
	comps := []Component{{Name: "@status", Raw: `"@status"`}}
	if status != http.StatusNoContent && h.Get(HeaderContentDigest) != "" {
		comps = append(comps, Component{Name: "content-digest", Raw: `"content-digest"`})
	}
	for _, name := range []string{"content-type", "content-range", "retry-after", "location", "node-protocol", "node-e2ee", "node-range", "node-offset"} {
		if h.Get(name) != "" {
			comps = append(comps, Component{Name: name, Raw: `"` + name + `"`})
		}
	}
	if req != nil {
		raw := `"signature";req;key=` + sfString(req.Label)
		comps = append(comps, Component{Name: "signature", Raw: raw})
	}
	return comps
}

func responseComponentValue(h http.Header, status int, name string, req *ResponseBinding) (string, bool) {
	switch name {
	case "@status":
		return strconv.Itoa(status), true
	case "signature":
		if req == nil {
			return "", false
		}
		return ":" + base64.StdEncoding.EncodeToString(req.Signature) + ":", true
	default:
		if !responseComponents[name] {
			return "", false
		}
		return fieldComponentValue(h, name)
	}
}

// SignResponse signs a Server response (including error and 204 responses)
// with the active server_key. It adds Content-Digest for non-204 responses
// when absent and writes Signature-Input and Signature headers into h.
func SignResponse(h http.Header, in ResponseSignInput) *errors.Error {
	if h == nil || in.ServerKey == nil || in.ServerKeyID == "" {
		return npErr("NP_SYS803", "cannot sign response: missing server key")
	}
	if in.Status < 100 || in.Status > 599 {
		return npErr("NP_SYS803", "cannot sign response: invalid status")
	}
	if in.Status != http.StatusNoContent && h.Get(HeaderContentDigest) == "" {
		h.Set(HeaderContentDigest, ContentDigestSHA256(in.Body))
	}
	nonce := in.Nonce
	if nonce == "" {
		n, err := platform.NewNonce(32)
		if err != nil {
			return npErr("NP_SYS803", "cannot generate nonce")
		}
		nonce = n
	}
	comps := responseCoveredComponents(h, in.Status, in.Request)
	parts := make([]string, len(comps))
	for i, c := range comps {
		parts[i] = c.Raw
	}
	compsText := "(" + strings.Join(parts, " ") + ")"
	paramsText := ";created=" + strconv.FormatInt(in.Now.Unix(), 10) +
		";nonce=" + sfString(nonce) + ";keyid=" + sfString(in.ServerKeyID) +
		";alg=" + sfString(SignatureAlgP256SHA256) + ";tag=" + sfString(SignatureTagSuzumeNode)
	var base strings.Builder
	for _, c := range comps {
		val, ok := responseComponentValue(h, in.Status, c.Name, in.Request)
		if !ok {
			return npErr("NP_SYS803", "response component has no value: "+c.Name)
		}
		base.WriteString(c.Raw)
		base.WriteString(": ")
		base.WriteString(val)
		base.WriteByte('\n')
	}
	base.WriteString(`"@signature-params": `)
	base.WriteString(compsText)
	base.WriteString(paramsText)
	raw, err := svcrypto.SignP256Raw(in.ServerKey, []byte(base.String()))
	if err != nil {
		return npErr("NP_SYS803", "cannot sign response")
	}
	h.Set(HeaderSignatureInput, "sig1="+compsText+paramsText)
	h.Set(HeaderSignature, "sig1=:"+base64.StdEncoding.EncodeToString(raw)+":")
	return nil
}

// ResponseVerifyInput configures VerifyResponse.
type ResponseVerifyInput struct {
	Status        int
	Header        http.Header
	Body          []byte
	Now           time.Time
	ExpectedKeyID string
	PublicKey     *ecdsa.PublicKey
	Request       *ResponseBinding
}

// VerifyResponse verifies a signed Server response against the pinned
// server_key, the covered @status/content-digest components, the
// "signature";req binding and ±60 s freshness.
func VerifyResponse(in ResponseVerifyInput) (*ParsedSignature, *errors.Error) {
	if in.PublicKey == nil || in.ExpectedKeyID == "" {
		return nil, npErr("NP_AUT201", "server key is not pinned")
	}
	input, e := ParseSignatureInput(in.Header.Get(HeaderSignatureInput))
	if e != nil {
		return nil, e
	}
	sigs, e := ParseSignatureHeader(in.Header.Get(HeaderSignature))
	if e != nil {
		return nil, e
	}
	if len(input.Signatures) != 1 || input.Signatures[0].Label != "sig1" {
		return nil, npErr("NP_AUT202", "response must carry exactly one sig1 signature")
	}
	sig := input.Signatures[0]
	raw, ok := sigs["sig1"]
	if !ok || len(raw) != 64 {
		return nil, npErr("NP_AUT202", "response signature is missing or not raw r||s (64 bytes)")
	}
	if e := checkParams(sig, ""); e != nil {
		return nil, e
	}
	if sig.KeyID != in.ExpectedKeyID {
		return nil, npErr("NP_AUT202", "response keyid is not the pinned server_key")
	}
	covered, e := coveredUnique(sig.Comps, responseComponents, true)
	if e != nil {
		return nil, e
	}
	if !covered["@status"] {
		return nil, npErr("NP_AUT202", "@status must be covered on a response")
	}
	digestHeader := strings.TrimSpace(in.Header.Get(HeaderContentDigest))
	if in.Status != http.StatusNoContent && len(in.Body) > 0 {
		if !covered["content-digest"] || digestHeader == "" {
			return nil, npErr("NP_AUT202", "content-digest must be covered on a non-204 response with a body")
		}
	}
	if digestHeader != "" {
		if !covered["content-digest"] && in.Status != http.StatusNoContent {
			return nil, npErr("NP_AUT202", "content-digest must be covered on a non-204 response")
		}
		if e := VerifyContentDigest(digestHeader, in.Body); e != nil {
			return nil, e
		}
	}
	// Request-signature binding rules.
	bindingSeen := false
	for _, c := range sig.Comps {
		if c.Name != "signature" {
			continue
		}
		bindingSeen = true
		if in.Request == nil || c.Raw != `"signature";req;key=`+sfString(in.Request.Label) {
			return nil, npErr("NP_AUT202", "response signature binding does not match the request signature")
		}
	}
	if in.Request != nil && !bindingSeen {
		return nil, npErr("NP_AUT202", "response must bind the request signature")
	}
	if e := checkClock(sig.Created, in.Now); e != nil {
		return nil, e
	}
	var base strings.Builder
	for _, c := range sig.Comps {
		val, ok := responseComponentValue(in.Header, in.Status, c.Name, in.Request)
		if !ok {
			return nil, npErr("NP_AUT202", "covered component has no value: "+c.Name)
		}
		base.WriteString(c.Raw)
		base.WriteString(": ")
		base.WriteString(val)
		base.WriteByte('\n')
	}
	base.WriteString(`"@signature-params": `)
	base.WriteString(sig.CompsText)
	base.WriteString(sig.ParamsText)
	if !svcrypto.VerifyP256Raw(in.PublicKey, []byte(base.String()), raw) {
		return nil, npErr("NP_AUT202", "response signature verification failed")
	}
	return &sig, nil
}
