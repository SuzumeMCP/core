package nodes

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// Confirmation-code Crockford Base32 alphabet (SNP v0.2.0 §3: excludes I, L,
// O, U; accepts 0 and 1; input I/L normalize to 1 and O to 0).
const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// PairRequest is the validated POST /node/v0/pair payload.
type PairRequest struct {
	Name             string
	Platform         string
	Software         string
	Host             string
	ProtocolVersions []string
	Tags             []string
	NodeCommit       string
	IPHash           string
}

// PairResponse is the POST /node/v0/pair 201 body (signed self-signed with
// ServerKey by the HTTP layer).
type PairResponse struct {
	PairingID   string       `json:"pairing_id"`
	ServerKey   svcrypto.JWK `json:"server_key"`
	ServerNonce string       `json:"server_nonce"`
	ExpiresIn   int          `json:"expires_in"`
}

// PairingStatus is the GET /node/v0/pair/{id} 200 body.
type PairingStatus struct {
	Status string `json:"status"`
	NodeID string `json:"node_id,omitempty"`
}

// ApproveResult reports a successfully approved pairing.
type ApproveResult struct {
	PairingID string
	NodeID    string
}

// ConfirmationCode computes the SNP v0.2.0 confirmation code:
// SHA-256 of RFC 8785 JCS {pairing_id, node_key, node_nonce, server_key,
// server_nonce}; the leading 40 bits (digest[0..4] big-endian) are emitted
// MSB-first as 8 Crockford Base32 characters, formatted XXXX-XXXX.
func ConfirmationCode(pairingID string, nodeKey svcrypto.JWK, nodeNonce string, serverKey svcrypto.JWK, serverNonce string) (string, error) {
	obj := map[string]any{
		"pairing_id": pairingID,
		"node_key": map[string]string{
			"kty": nodeKey.Kty, "crv": nodeKey.Crv, "x": nodeKey.X, "y": nodeKey.Y,
		},
		"node_nonce": nodeNonce,
		"server_key": map[string]string{
			"kty": serverKey.Kty, "crv": serverKey.Crv, "x": serverKey.X, "y": serverKey.Y,
		},
		"server_nonce": serverNonce,
	}
	jcs, err := snp.JCS(obj)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(jcs)
	v := uint64(sum[0])<<32 | uint64(sum[1])<<24 | uint64(sum[2])<<16 | uint64(sum[3])<<8 | uint64(sum[4])
	var out [8]byte
	for i := 0; i < 8; i++ {
		out[i] = crockfordAlphabet[(v>>uint(35-5*i))&0x1F]
	}
	return string(out[:4]) + "-" + string(out[4:]), nil
}

// NormalizeConfirmationCode uppercases, strips hyphens and whitespace and
// maps I/L to 1 and O to 0. It returns the 8-character normalized code and
// whether it is a valid Crockford Base32 confirmation code.
func NormalizeConfirmationCode(in string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(in)) {
		switch r {
		case '-', ' ', '\t':
			continue
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		if !strings.ContainsRune(crockfordAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != 8 {
		return "", false
	}
	return b.String(), true
}

// NodeCommit computes the unpadded base64url SHA-256 of RFC 8785 JCS
// {"node_key": <JWK>, "node_nonce": <nonce>} sent in POST /pair.
func NodeCommit(nodeKey svcrypto.JWK, nodeNonce string) (string, error) {
	if err := nodeKey.Validate(); err != nil {
		return "", err
	}
	obj := map[string]any{
		"node_key": map[string]string{
			"kty": nodeKey.Kty, "crv": nodeKey.Crv, "x": nodeKey.X, "y": nodeKey.Y,
		},
		"node_nonce": nodeNonce,
	}
	jcs, err := snp.JCS(obj)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(jcs)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func validPairText(field, s string, maxRunes int, required bool) *errors.Error {
	if s == "" {
		if required {
			return npErr("NP_TRN101", field+" is required")
		}
		return nil
	}
	if !utf8.ValidString(s) {
		return npErr("NP_TRN101", field+" is not valid UTF-8")
	}
	if utf8.RuneCountInString(s) > maxRunes {
		return npErr("NP_TRN101", field+" is too long")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return npErr("NP_TRN101", field+" must not contain control characters")
		}
	}
	return nil
}

// wireVersionSupported reports whether the Node's protocol_versions[] shares
// a wire version with the Server's offer (only "0.2").
func wireVersionSupported(versions []string) (anyCompatible bool, anyParsed bool) {
	for _, v := range versions {
		major, minor, _, ok := parseNodeProtocol(strings.TrimSpace(v))
		if !ok {
			continue
		}
		anyParsed = true
		if major == 0 && minor == 2 {
			anyCompatible = true
		}
	}
	return anyCompatible, anyParsed
}

func b64url(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func base64RawURLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func spkiFromJWK(jwk svcrypto.JWK) ([]byte, error) {
	pub, err := jwk.PublicKey()
	if err != nil {
		return nil, err
	}
	return svcrypto.MarshalP256SPKI(pub)
}

// Pair starts a pairing (POST /node/v0/pair). The request is unsigned; the
// 201 response is signed with the server_key returned in the body.
func (s *Service) Pair(ctx context.Context, req PairRequest) (*PairResponse, *errors.Error) {
	if s.pairingClosed {
		return nil, npErr("NP_AUT205", "pairing is closed")
	}
	if s.bundleSnapshot() == nil {
		return nil, npErr("NP_SYS804", "no verified SNP bundle is available; pairing is disabled (fail-closed)")
	}
	if e := validPairText("name", req.Name, MaxPairingNameRunes, true); e != nil {
		return nil, e
	}
	for _, f := range []struct {
		name string
		val  string
		max  int
	}{
		{"platform", req.Platform, 64}, {"software", req.Software, 128}, {"host", req.Host, 128},
	} {
		if e := validPairText(f.name, f.val, f.max, false); e != nil {
			return nil, e
		}
	}
	if len(req.Tags) > 32 {
		return nil, npErr("NP_TRN101", "tags is too long")
	}
	for _, tag := range req.Tags {
		if e := validPairText("tags", tag, 64, false); e != nil {
			return nil, e
		}
	}
	if len(req.ProtocolVersions) == 0 {
		return nil, npErr("NP_TRN101", "protocol_versions is required")
	}
	compat, parsed := wireVersionSupported(req.ProtocolVersions)
	if !parsed {
		return nil, npErr("NP_TRN101", "protocol_versions is malformed")
	}
	if !compat {
		return nil, npErr("NP_TRN105", "no mutually supported protocol version; supported_versions: [0.2]").WithSupportedVersions(SupportedProtocolWire)
	}
	commit, derr := base64.RawURLEncoding.DecodeString(req.NodeCommit)
	if derr != nil || len(commit) != sha256.Size || len(req.NodeCommit) != 43 {
		return nil, npErr("NP_TRN101", "node_commit must be unpadded base64url of a 32-byte SHA-256")
	}

	now := s.now()
	if _, err := s.st.PairingExpireDue(ctx, now.Unix()); err != nil {
		return nil, npErr("NP_SYS803", "pairing store unavailable")
	}
	pending, err := s.st.PairingCountPending(ctx, now.Unix())
	if err != nil {
		return nil, npErr("NP_SYS803", "pairing store unavailable")
	}
	if pending >= s.pendingMax {
		return nil, npErr("NP_SYS801", "pending pairing queue is full; retry after the earliest pairing expires")
	}
	pairingID, gerr := s.gen.New(platform.PrefixPairing)
	if gerr != nil {
		return nil, npErr("NP_SYS803", "cannot generate pairing id")
	}
	serverNonce, nerr := platform.NewNonce(32)
	if nerr != nil {
		return nil, npErr("NP_SYS803", "cannot generate server nonce")
	}
	tagsJSON := ""
	if len(req.Tags) > 0 {
		if b, jerr := json.Marshal(req.Tags); jerr == nil {
			tagsJSON = string(b)
		}
	}
	p := store.Pairing{
		PairingID: pairingID, NodeCommit: req.NodeCommit, NodeNonce: "", ServerNonce: serverNonce,
		ServerKeyID: s.signer.keyID, Status: store.PairingCommitted, IPHash: req.IPHash,
		CreatedAt: now.Unix(), ExpiresAt: now.Unix() + PairingTTLSeconds,
		Name: req.Name, Platform: req.Platform, Software: req.Software, Host: req.Host, TagsJSON: tagsJSON,
	}
	if err := s.st.PairingCreate(ctx, p); err != nil {
		return nil, npErr("NP_SYS803", "cannot create pairing")
	}
	return &PairResponse{
		PairingID:   pairingID,
		ServerKey:   s.signer.jwk,
		ServerNonce: serverNonce,
		ExpiresIn:   int(PairingTTLSeconds),
	}, nil
}

// expirePairing marks due pairings expired and returns the requested one
// when it exists. Expired and discarded pairings answer 410 NP_AUT206.
func (s *Service) expirePairing(ctx context.Context, pairingID string) (store.Pairing, *errors.Error) {
	now := s.now().Unix()
	if _, err := s.st.PairingExpireDue(ctx, now); err != nil {
		return store.Pairing{}, npErr("NP_SYS803", "pairing store unavailable")
	}
	p, err := s.st.PairingGet(ctx, pairingID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return store.Pairing{}, npErr("NP_AUT206", "pairing is expired or unknown")
		}
		return store.Pairing{}, npErr("NP_SYS803", "pairing store unavailable")
	}
	if p.Status == store.PairingExpired || p.Status == store.PairingDiscarded {
		return store.Pairing{}, npErr("NP_AUT206", "pairing is expired or discarded")
	}
	return p, nil
}

// Reveal completes the commit-reveal step (POST /pair/{id}/reveal). The HTTP
// layer has already verified the request signature with nodeKey. A mismatch
// against node_commit discards the pairing and returns 410 NP_AUT206; an
// identical replay is idempotent (nil error); a different payload discards.
func (s *Service) Reveal(ctx context.Context, pairingID string, nodeKey svcrypto.JWK, nodeNonce string) *errors.Error {
	if err := nodeKey.Validate(); err != nil {
		return npErr("NP_TRN101", "node_key is not a valid P-256 JWK")
	}
	if nb, derr := base64.RawURLEncoding.DecodeString(nodeNonce); derr != nil || len(nb) != 32 || len(nodeNonce) > 64 {
		return npErr("NP_TRN101", "node_nonce must be unpadded base64url of 32 random bytes")
	}
	p, e := s.expirePairing(ctx, pairingID)
	if e != nil {
		return e
	}
	if p.Status == store.PairingApproved || p.Status == store.PairingDenied {
		return npErr("NP_AUT206", "pairing is already terminal")
	}
	now := s.now().Unix()
	// Verify the commitment before anything else: a reveal whose node_key or
	// node_nonce does not match node_commit discards the pairing (410 AUT206).
	commit, cerr := NodeCommit(nodeKey, nodeNonce)
	if cerr != nil || subtle.ConstantTimeCompare([]byte(commit), []byte(p.NodeCommit)) != 1 {
		_ = s.st.PairingDiscard(ctx, pairingID, now)
		return npErr("NP_AUT206", "reveal does not match node_commit; pairing discarded")
	}
	spki, serr := spkiFromJWK(nodeKey)
	if serr != nil {
		return npErr("NP_TRN101", "node_key is not a valid P-256 JWK")
	}
	// node_keys.key_id = 'sha256:' + hex(sha256(SPKI DER)) (plan §2.3.4, Q4 A);
	// node_keys.jkt = RFC 7638 JWK thumbprint (HTTP-signature wire keyid).
	keyID := svcrypto.KeyIDFromSPKI(spki)
	jkt, jerr := nodeKey.Thumbprint()
	if jerr != nil {
		return npErr("NP_TRN101", "node_key is not a valid P-256 JWK")
	}
	// A key already bound to any node_id (including a revoked one) is refused.
	if bound, berr := s.st.NodeKeyExists(ctx, keyID); berr != nil {
		return npErr("NP_SYS803", "node key lookup failed")
	} else if bound {
		return npErr("NP_TRN107", "node_key is already bound to another node")
	}
	if bound, berr := s.st.NodeKeyExistsByJKT(ctx, jkt); berr != nil {
		return npErr("NP_SYS803", "node key lookup failed")
	} else if bound {
		return npErr("NP_TRN107", "node_key is already bound to another node")
	}
	switch p.Status {
	case store.PairingCommitted:
		ok, uerr := s.st.PairingMarkRevealed(ctx, pairingID, b64url(spki), nodeNonce, now)
		if uerr != nil {
			return npErr("NP_SYS803", "cannot record reveal")
		}
		if !ok {
			return npErr("NP_AUT206", "pairing is expired or discarded")
		}
		return nil
	case store.PairingRevealed:
		// Identical replay: the commit matched, which implies the same
		// node_key and node_nonce. Idempotent 204 (no expiry/mismatch reset).
		return nil
	default:
		return npErr("NP_AUT206", "pairing is expired or discarded")
	}
}

// Poll returns GET /pair/{id} status (pending | approved | denied). Expired,
// discarded and unknown pairings answer 410 NP_AUT206.
func (s *Service) Poll(ctx context.Context, pairingID string) (*PairingStatus, *errors.Error) {
	p, e := s.expirePairing(ctx, pairingID)
	if e != nil {
		return nil, e
	}
	switch p.Status {
	case store.PairingCommitted, store.PairingRevealed:
		return &PairingStatus{Status: "pending"}, nil
	case store.PairingApproved:
		return &PairingStatus{Status: "approved", NodeID: p.NodeID}, nil
	case store.PairingDenied:
		return &PairingStatus{Status: "denied"}, nil
	default:
		return nil, npErr("NP_AUT206", "pairing is expired or discarded")
	}
}

// Approve approves a revealed pairing with the human-confirmed (pairing_id,
// code). Mismatches increment the pairing's counter; the third mismatch
// discards it. The pairing is approved only when the code matches the
// confirmation code computed for this exact pairing.
func (s *Service) Approve(ctx context.Context, pairingID, code, decidedBy string) (*ApproveResult, *errors.Error) {
	norm, formatOK := NormalizeConfirmationCode(code)
	p, e := s.expirePairing(ctx, pairingID)
	if e != nil {
		return nil, e
	}
	if p.Status == store.PairingApproved || p.Status == store.PairingDenied {
		return nil, npErr("NP_TRN107", "pairing has already been decided")
	}
	now := s.now().Unix()
	if p.NodeKey == "" {
		return nil, npErr("NP_AUT205", "pairing has not been revealed yet")
	}
	spki, derr := decodeB64URL(p.NodeKey)
	if derr != nil {
		return nil, npErr("NP_SYS803", "stored pairing node_key is invalid")
	}
	pub, perr := svcrypto.ParseP256SPKI(spki)
	if perr != nil {
		return nil, npErr("NP_SYS803", "stored pairing node_key is invalid")
	}
	nodeJWK, jerr := svcrypto.JWKFromP256(pub)
	if jerr != nil {
		return nil, npErr("NP_SYS803", "stored pairing node_key is invalid")
	}
	if p.ServerKeyID != s.signer.keyID {
		return nil, npErr("NP_SYS803", "pairing was created with a different server_key")
	}
	expected, cerr := ConfirmationCode(pairingID, nodeJWK, p.NodeNonce, s.signer.jwk, p.ServerNonce)
	if cerr != nil {
		return nil, npErr("NP_SYS803", "cannot compute confirmation code")
	}
	expectedNorm, _ := NormalizeConfirmationCode(expected)
	if !formatOK || subtle.ConstantTimeCompare([]byte(norm), []byte(expectedNorm)) != 1 {
		_, discarded, ierr := s.st.PairingIncrementMismatch(ctx, pairingID, now)
		if ierr != nil {
			return nil, npErr("NP_SYS803", "cannot record mismatched confirmation code")
		}
		if discarded {
			return nil, npErr("NP_AUT206", "confirmation code mismatched 3 times; pairing discarded")
		}
		return nil, npErr("NP_AUT205", "confirmation code does not match the pairing")
	}
	// node_keys.key_id = 'sha256:' + hex(sha256(SPKI DER)) (plan §2.3.4, Q4 A);
	// node_keys.jkt = RFC 7638 JWK thumbprint (HTTP-signature wire keyid).
	keyID := svcrypto.KeyIDFromSPKI(spki)
	jkt, jerr := nodeJWK.Thumbprint()
	if jerr != nil {
		return nil, npErr("NP_SYS803", "stored pairing node_key is invalid")
	}
	nodeID, gerr := s.gen.New(platform.PrefixNode)
	if gerr != nil {
		return nil, npErr("NP_SYS803", "cannot generate node id")
	}
	name := p.Name
	if name == "" {
		name = nodeID
	}
	softwareJSON := ""
	if p.Software != "" {
		if b, merr := json.Marshal(map[string]string{"software": p.Software}); merr == nil {
			softwareJSON = string(b)
		}
	}
	err := s.st.CreateNodeFromPairing(ctx, store.ApproveNodeParams{
		PairingID: pairingID, NodeID: nodeID, Name: name, Platform: p.Platform,
		SoftwareJSON: softwareJSON, Host: p.Host, TagsJSON: p.TagsJSON,
		KeyID: keyID, JKT: jkt, PublicKeySPKI: spki, ApprovedBy: decidedBy, Now: now,
	})
	if err != nil {
		if isConflict(err) {
			return nil, npErr("NP_TRN107", "pairing cannot be approved or node_key is already bound")
		}
		if store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_AUT206", "pairing is expired or unknown")
		}
		return nil, npErr("NP_SYS803", "cannot approve pairing")
	}
	return &ApproveResult{PairingID: pairingID, NodeID: nodeID}, nil
}

// Deny denies a pending pairing.
func (s *Service) Deny(ctx context.Context, pairingID, decidedBy string) *errors.Error {
	p, e := s.expirePairing(ctx, pairingID)
	if e != nil {
		return e
	}
	if p.Status == store.PairingApproved || p.Status == store.PairingDenied {
		return npErr("NP_TRN107", "pairing has already been decided")
	}
	ok, err := s.st.PairingDeny(ctx, pairingID, decidedBy, s.now().Unix())
	if err != nil {
		return npErr("NP_SYS803", "cannot deny pairing")
	}
	if !ok {
		return npErr("NP_AUT206", "pairing is expired or unknown")
	}
	return nil
}

// Keep ecdh import referenced (Envelope helpers live in e2ee.go).
var _ = ecdh.P256
