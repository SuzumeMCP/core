package snp

import (
	"crypto/ecdh"
	"strconv"
	"strings"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
)

// SNP v0.2.0 §5 End-to-End Encryption: HPKE base mode
// (DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM), info
// "suzume-node-e2ee-v1", `kid` = RFC 7638 thumbprint of the RECIPIENT's
// e2ee_key, symmetric 4x4 policy negotiation and no plaintext fallback when
// either peer requires E2EE.
const (
	// PolicyOff disables E2EE for a peer.
	PolicyOff = "off"
	// PolicyPrefer uses E2EE when the peer supports it.
	PolicyPrefer = "prefer"
	// PolicyRequire refuses plaintext on production endpoints.
	PolicyRequire = "require"

	// ModeE2EE is the negotiated encrypted mode.
	ModeE2EE = "e2ee"
	// ModePlaintext is the negotiated signed-plaintext mode.
	ModePlaintext = "plaintext"
	// ModeBlocked is the blocked negotiation mode (CRP301 / CRP302).
	ModeBlocked = "blocked"

	// E2EEKeyGraceSeconds is the previous e2ee_key decryption grace period.
	E2EEKeyGraceSeconds int64 = 300
	// ContentTypeE2EE is the media type of encrypted bodies.
	ContentTypeE2EE = "application/suzume-node-e2ee"
	// HeaderNodeE2EE carries kid and inner type on encrypted bodies.
	HeaderNodeE2EE = "Node-E2EE"
	// E2EESuite is the SNP v0.2.0 e2ee_suites identifier implemented here.
	E2EESuite = svcrypto.E2EESuite
)

// PeerState is one peer's declared E2EE capability (supported + policy).
type PeerState struct {
	Supported bool
	Policy    string
}

// E2EEOff is the state of a peer that does not support E2EE.
func E2EEOff() PeerState { return PeerState{Supported: false, Policy: PolicyOff} }

// Valid reports whether the state is one of the four legal combinations:
// {supported:false, policy:off} or supported:true with off|prefer|require.
func (p PeerState) Valid() bool {
	switch p.Policy {
	case PolicyOff:
		return true // supported false or true with off
	case PolicyPrefer, PolicyRequire:
		return p.Supported
	default:
		return false
	}
}

// ParsePeerState validates a declared (supported, policy) pair. Invalid
// combinations are NP_TRN101 (policy prefer/require require supported=true).
func ParsePeerState(supported bool, policy string) (PeerState, *errors.Error) {
	p := PeerState{Supported: supported, Policy: strings.ToLower(strings.TrimSpace(policy))}
	if !p.Valid() {
		return PeerState{}, npErr("NP_TRN101", "e2ee policy must be off, prefer or require, and prefer/require require supported=true")
	}
	if !supported {
		p.Policy = PolicyOff
	}
	return p, nil
}

// Negotiation is the symmetric E2EE negotiation result.
type Negotiation struct {
	Mode      string // e2ee | plaintext | blocked
	ErrorCode string // NP_CRP301 or NP_CRP302 when Mode is blocked
}

// Negotiate applies the SNP v0.2.0 symmetric negotiation rule to the Server
// and Node states (order does not matter):
//
//  1. either side require: other supported=false -> blocked CRP302;
//     other supported=true, policy=off -> blocked CRP301; otherwise e2ee.
//  2. no side require: both supported and at least one prefer -> e2ee;
//     otherwise plaintext.
func Negotiate(server, node PeerState) Negotiation {
	server = normalizePeer(server)
	node = normalizePeer(node)
	if server.Policy == PolicyRequire || node.Policy == PolicyRequire {
		other := node
		if node.Policy == PolicyRequire {
			other = server
		}
		// If both require, both are supported by Valid(); e2ee.
		if server.Policy == PolicyRequire && node.Policy == PolicyRequire {
			return Negotiation{Mode: ModeE2EE}
		}
		if !other.Supported {
			return Negotiation{Mode: ModeBlocked, ErrorCode: "NP_CRP302"}
		}
		if other.Policy == PolicyOff {
			return Negotiation{Mode: ModeBlocked, ErrorCode: "NP_CRP301"}
		}
		return Negotiation{Mode: ModeE2EE}
	}
	if server.Supported && node.Supported && server.Policy != PolicyOff && node.Policy != PolicyOff &&
		(server.Policy == PolicyPrefer || node.Policy == PolicyPrefer) {
		return Negotiation{Mode: ModeE2EE}
	}
	return Negotiation{Mode: ModePlaintext}
}

func normalizePeer(p PeerState) PeerState {
	if !p.Supported {
		return PeerState{Supported: false, Policy: PolicyOff}
	}
	switch p.Policy {
	case PolicyOff, PolicyPrefer, PolicyRequire:
		return p
	default:
		return PeerState{Supported: true, Policy: PolicyOff}
	}
}

func requiresE2EE(server, node PeerState) bool {
	return normalizePeer(server).Policy == PolicyRequire || normalizePeer(node).Policy == PolicyRequire
}

// Direction selects which peer is the recipient of an E2EE envelope.
type Direction int

const (
	// NodeToServer is a Node request: the recipient is the Server.
	NodeToServer Direction = iota
	// ServerToNode is a Server response/job: the recipient is the Node.
	ServerToNode
)

// EnvelopeKeys carries the current (and optional previous, within grace)
// e2ee key identifiers and public keys of both peers.
type EnvelopeKeys struct {
	ServerKid       string
	ServerKey       *ecdh.PublicKey
	ServerPrevKid   string
	ServerPrevKey   *ecdh.PublicKey
	ServerPrevUntil int64

	NodeKid       string
	NodeKey       *ecdh.PublicKey
	NodePrevKid   string
	NodePrevKey   *ecdh.PublicKey
	NodePrevUntil int64
}

// RecipientKid is the single direction table for the `kid`: it is ALWAYS the
// RFC 7638 thumbprint of the RECIPIENT's e2ee_key (never the signing key).
// Node -> Server envelopes use the Server's kid; Server -> Node envelopes use
// the Node's kid.
func RecipientKid(dir Direction, keys EnvelopeKeys) (string, *errors.Error) {
	var kid string
	switch dir {
	case NodeToServer:
		kid = keys.ServerKid
	case ServerToNode:
		kid = keys.NodeKid
	default:
		return "", npErr("NP_CRP304", "unknown E2EE direction")
	}
	if kid == "" {
		return "", npErr("NP_CRP304", "recipient e2ee key id is missing")
	}
	return kid, nil
}

func recipientPublicKey(dir Direction, keys EnvelopeKeys) *ecdh.PublicKey {
	if dir == NodeToServer {
		return keys.ServerKey
	}
	return keys.NodeKey
}

// SealBody is the single outbound E2EE choke point. It returns:
//   - wire bytes, encrypted=false when the negotiated mode is plaintext (only
//     possible when neither peer requires E2EE);
//   - wire bytes, encrypted=true when encrypted with HPKE;
//   - an error and NO plaintext bytes whenever the negotiation is blocked or
//     E2EE is required but cannot be produced (missing key / encryption
//     failure). Plaintext never falls back under policy=require.
func SealBody(dir Direction, server, node PeerState, keys EnvelopeKeys, aad, plaintext []byte) (wire []byte, encrypted bool, e *errors.Error) {
	neg := Negotiate(server, node)
	require := requiresE2EE(server, node)
	switch neg.Mode {
	case ModeBlocked:
		return nil, false, npErr(neg.ErrorCode, "E2EE negotiation is blocked")
	case ModePlaintext:
		return append([]byte(nil), plaintext...), false, nil
	}
	if _, ke := RecipientKid(dir, keys); ke != nil || recipientPublicKey(dir, keys) == nil {
		if require {
			return nil, false, npErr("NP_CRP301", "E2EE is required but the recipient e2ee key is missing")
		}
		return append([]byte(nil), plaintext...), false, nil
	}
	out, err := svcrypto.SealP256HPKE(recipientPublicKey(dir, keys), aad, plaintext)
	if err != nil {
		if require {
			return nil, false, npErr("NP_CRP301", "E2EE is required but encryption failed")
		}
		return append([]byte(nil), plaintext...), false, nil
	}
	return out, true, nil
}

// EnvelopePrivateKeys carries the decryption keys for OpenBody.
type EnvelopePrivateKeys struct {
	Server     *ecdh.PrivateKey
	ServerPrev *ecdh.PrivateKey
	Node       *ecdh.PrivateKey
	NodePrev   *ecdh.PrivateKey
}

// CheckRecipientKid applies the key-rotation grace period (300 s) to a
// received kid. It returns usePrevious=true when kid is the previous key
// inside its grace window; an unknown kid or an expired previous kid is
// NP_CRP304 (409 E2EE_KEY_MISMATCH).
func CheckRecipientKid(now int64, currentKid, prevKid string, prevUntil int64, kid string) (usePrevious bool, e *errors.Error) {
	if kid == "" {
		return false, npErr("NP_CRP303", "encrypted body has no kid")
	}
	if kid == currentKid {
		return false, nil
	}
	if prevKid != "" && kid == prevKid && now <= prevUntil {
		return true, nil
	}
	return false, npErr("NP_CRP304", "e2ee kid is stale or unknown; re-run PUT /node/v0/e2ee")
}

// OpenBody is the single inbound E2EE choke point. It decrypts an encrypted
// body for the recipient selected by dir, enforces the negotiated mode, the
// recipient-key kid rule with the 300 s grace period and rejects every
// failure with NP_CRP301 (plaintext refused / blocked), NP_CRP302 (blocked
// against unsupported peer), NP_CRP303 (decryption failed or body < 81
// bytes) or NP_CRP304 (stale kid). Plaintext is never returned when E2EE is
// required.
func OpenBody(dir Direction, server, node PeerState, keys EnvelopeKeys, privs EnvelopePrivateKeys, headerKid string, aad, wire []byte, now int64) ([]byte, *errors.Error) {
	neg := Negotiate(server, node)
	require := requiresE2EE(server, node)
	if neg.Mode == ModeBlocked {
		return nil, npErr(neg.ErrorCode, "E2EE negotiation is blocked")
	}
	headerKid = strings.TrimSpace(headerKid)
	if headerKid == "" {
		if neg.Mode == ModeE2EE || require {
			return nil, npErr("NP_CRP301", "plaintext body refused: E2EE is required")
		}
		return append([]byte(nil), wire...), nil
	}
	// An encrypted body when plaintext was negotiated is not accepted either.
	if neg.Mode == ModePlaintext {
		return nil, npErr("NP_CRP301", "encrypted body was not negotiated")
	}
	expectedKid, ke := RecipientKid(dir, keys)
	if ke != nil {
		if require {
			return nil, npErr("NP_CRP301", "recipient e2ee key is not available")
		}
		return nil, npErr("NP_CRP304", "recipient e2ee key is not available")
	}
	if headerKid != expectedKid {
		// Only the recipient's previous key inside its grace window is valid.
		var prevKid string
		var prevUntil int64
		var prevPriv *ecdh.PrivateKey
		if dir == NodeToServer {
			prevKid, prevUntil, prevPriv = keys.ServerPrevKid, keys.ServerPrevUntil, privs.ServerPrev
		} else {
			prevKid, prevUntil, prevPriv = keys.NodePrevKid, keys.NodePrevUntil, privs.NodePrev
		}
		usePrev, ce := CheckRecipientKid(now, expectedKid, prevKid, prevUntil, headerKid)
		if ce != nil {
			return nil, ce
		}
		if !usePrev || prevPriv == nil {
			return nil, npErr("NP_CRP304", "previous e2ee key is no longer available")
		}
		pt, err := svcrypto.OpenP256HPKE(prevPriv, aad, wire)
		if err != nil {
			return nil, npErr("NP_CRP303", "E2EE decryption failed")
		}
		return pt, nil
	}
	priv := privs.Server
	if dir == ServerToNode {
		priv = privs.Node
	}
	if priv == nil {
		return nil, npErr("NP_CRP304", "recipient private key is unavailable")
	}
	pt, err := svcrypto.OpenP256HPKE(priv, aad, wire)
	if err != nil {
		return nil, npErr("NP_CRP303", "E2EE decryption failed")
	}
	return pt, nil
}

// NodeE2EEHeader is the parsed Node-E2EE header value.
type NodeE2EEHeader struct {
	Kid  string
	Type string
}

// FormatNodeE2EEHeader builds `kid="<kid>", type="<mime>"`.
func FormatNodeE2EEHeader(kid, mimeType string) string {
	return "kid=" + sfString(kid) + ", type=" + sfString(mimeType)
}

// ParseNodeE2EEHeader parses the Node-E2EE header value. kid and type are
// required; unknown or duplicate keys are rejected (NP_TRN101).
func ParseNodeE2EEHeader(v string) (NodeE2EEHeader, *errors.Error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return NodeE2EEHeader{}, npErr("NP_TRN101", "Node-E2EE header is required")
	}
	var h NodeE2EEHeader
	seen := map[string]bool{}
	for _, item := range splitTopLevel(v) {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return NodeE2EEHeader{}, npErr("NP_TRN101", "Node-E2EE header is malformed")
		}
		key := strings.ToLower(strings.TrimSpace(item[:eq]))
		val := strings.TrimSpace(item[eq+1:])
		str, after, ok := parseSFString(val)
		if !ok || after != "" {
			return NodeE2EEHeader{}, npErr("NP_TRN101", "Node-E2EE header parameters must be strings")
		}
		if seen[key] {
			return NodeE2EEHeader{}, npErr("NP_TRN101", "Node-E2EE header parameter is duplicated")
		}
		seen[key] = true
		switch key {
		case "kid":
			h.Kid = str
		case "type":
			h.Type = str
		default:
			return NodeE2EEHeader{}, npErr("NP_TRN101", "Node-E2EE header has an unknown parameter")
		}
	}
	if h.Kid == "" || h.Type == "" {
		return NodeE2EEHeader{}, npErr("NP_TRN101", "Node-E2EE header requires kid and type")
	}
	return h, nil
}

// RequestAAD carries the SNP v0.2.0 §5 request AAD fields (in line order):
// method, @authority, path+query, sig keyid, nonce, node-e2ee, node-range
// (empty if absent), content-range (empty if absent).
type RequestAAD struct {
	Method       string
	Authority    string
	PathQuery    string
	SigKeyID     string
	Nonce        string
	NodeE2EE     string
	NodeRange    string
	ContentRange string
}

// Bytes returns the LF-delimited AAD with no trailing LF and the normative
// canonicalization of §14 (uppercase method, lowercase authority, unquoted
// keyid/nonce, trimmed raw Node-E2EE, empty lines for absent ranges).
func (a RequestAAD) Bytes() []byte {
	return []byte(strings.Join([]string{
		strings.ToUpper(a.Method),
		strings.ToLower(a.Authority),
		a.PathQuery,
		a.SigKeyID,
		a.Nonce,
		strings.TrimSpace(a.NodeE2EE),
		a.NodeRange,
		a.ContentRange,
	}, "\n"))
}

// ResponseAAD carries the SNP v0.2.0 §5 response AAD fields (in line order):
// status, method, path+query, server keyid, original request nonce,
// node-e2ee, node-range (empty if absent).
type ResponseAAD struct {
	Status       int
	Method       string
	PathQuery    string
	ServerKeyID  string
	RequestNonce string
	NodeE2EE     string
	NodeRange    string
}

// Bytes returns the LF-delimited response AAD with no trailing LF.
func (a ResponseAAD) Bytes() []byte {
	return []byte(strings.Join([]string{
		strconv.Itoa(a.Status),
		strings.ToUpper(a.Method),
		a.PathQuery,
		a.ServerKeyID,
		a.RequestNonce,
		strings.TrimSpace(a.NodeE2EE),
		a.NodeRange,
	}, "\n"))
}
