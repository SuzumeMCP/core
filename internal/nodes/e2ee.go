package nodes

import (
	"context"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// E2EEServerInfo is the server{} object of GET/PUT /node/v0/e2ee.
type E2EEServerInfo struct {
	Supported bool          `json:"supported"`
	Policy    string        `json:"policy"`
	E2EEKey   *svcrypto.JWK `json:"e2ee_key,omitempty"`
}

// E2EEResponse is the GET/PUT /node/v0/e2ee 200 body. It is always HTTP 200
// when the negotiation request is valid, including mode "blocked" (error is
// then the SNP v0.2.0 §5 wire code "CRP301" or "CRP302", without the internal
// "NP_" namespace prefix).
type E2EEResponse struct {
	Server E2EEServerInfo `json:"server"`
	Mode   string         `json:"mode"`
	Error  *string        `json:"error"`
}

// E2EEPutRequest is the PUT /node/v0/e2ee body.
type E2EEPutRequest struct {
	Supported bool          `json:"supported"`
	Policy    string        `json:"policy"`
	E2EEKey   *svcrypto.JWK `json:"e2ee_key"`
}

// effectiveServerPeerState is the Server's negotiation state after applying
// the kill switch: when the bundle disables the HPKE suite, the Server can no
// longer offer E2EE.
func (s *Service) effectiveServerPeerState() snp.PeerState {
	if b := s.bundleSnapshot(); b != nil && b.E2EESuiteDisabled(snp.E2EESuite) {
		return snp.PeerState{Supported: false, Policy: snp.PolicyOff}
	}
	return s.ServerPeerState()
}

// negotiateWith runs the SNP symmetric negotiation against node.
func (s *Service) negotiateWith(node snp.PeerState) snp.Negotiation {
	server := s.effectiveServerPeerState()
	neg := snp.Negotiate(server, node)
	if !server.Supported && (s.e2eePolicy == snp.PolicyRequire || peerPolicyRequires(node)) {
		// The suite is disabled by the kill switch while someone requires E2EE.
		return snp.Negotiation{Mode: snp.ModeBlocked, ErrorCode: "NP_CRP301"}
	}
	return neg
}

// PolicyRequires is a tiny helper to keep negotiateWith readable.
func peerPolicyRequires(p snp.PeerState) bool { return p.Supported && p.Policy == snp.PolicyRequire }

// e2eeResponse builds the response body from the server declaration and the
// Node's current state.
func (s *Service) e2eeResponse(node snp.PeerState) *E2EEResponse {
	resp := &E2EEResponse{
		Server: E2EEServerInfo{Supported: s.ServerPeerState().Supported, Policy: s.e2eePolicy},
	}
	if s.ServerPeerState().Supported {
		jwk := s.e2eeJWK
		resp.Server.E2EEKey = &jwk
	}
	neg := s.negotiateWith(node)
	resp.Mode = neg.Mode
	if neg.Mode == snp.ModeBlocked {
		// The /e2ee body is SNP wire data (§5): error carries the bare SNP code
		// ("CRP301" / "CRP302"), not the internal NP_ namespace.
		code := errors.SNPCode(neg.ErrorCode)
		resp.Error = &code
	}
	return resp
}

// nodePeerState converts a node_e2ee row (or its absence) to a PeerState.
func nodePeerState(row store.NodeE2EE, found bool) snp.PeerState {
	if !found || !row.Supported {
		return snp.PeerState{Supported: false, Policy: snp.PolicyOff}
	}
	switch row.Policy {
	case snp.PolicyPrefer, snp.PolicyRequire, snp.PolicyOff:
		return snp.PeerState{Supported: true, Policy: row.Policy}
	default:
		return snp.PeerState{Supported: true, Policy: snp.PolicyOff}
	}
}

func (s *Service) nodeE2EEState(ctx context.Context, nodeID string) (store.NodeE2EE, bool, *errors.Error) {
	row, err := s.st.NodeE2EEGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return store.NodeE2EE{}, false, nil
		}
		return store.NodeE2EE{}, false, npErr("NP_SYS803", "node e2ee state lookup failed")
	}
	return row, true, nil
}

// GetE2EE implements GET /node/v0/e2ee. Before any PUT the Node is treated as
// {supported:false, policy:off}, which yields mode plaintext when the Server
// policy is off/prefer and mode blocked under require.
func (s *Service) GetE2EE(ctx context.Context, nodeID string) (*E2EEResponse, *errors.Error) {
	row, found, e := s.nodeE2EEState(ctx, nodeID)
	if e != nil {
		return nil, e
	}
	return s.e2eeResponse(nodePeerState(row, found)), nil
}

// PutE2EE implements PUT /node/v0/e2ee: it validates the Node's declaration,
// stores it (keeping the previous e2ee_key for the 300 s rotation grace when
// the kid changes) and returns the negotiated result.
func (s *Service) PutE2EE(ctx context.Context, nodeID string, req E2EEPutRequest) (*E2EEResponse, *errors.Error) {
	nodeState, e := snp.ParsePeerState(req.Supported, req.Policy)
	if e != nil {
		return nil, e
	}
	var point []byte
	var kid string
	if req.Supported && req.E2EEKey == nil && nodeState.Policy != snp.PolicyOff {
		return nil, npErr("NP_TRN101", "e2ee_key is required when supported=true and policy is prefer or require")
	}
	if req.Supported && req.E2EEKey != nil {
		if err := req.E2EEKey.Validate(); err != nil {
			return nil, npErr("NP_TRN101", "e2ee_key is not a valid P-256 JWK")
		}
		pub, perr := req.E2EEKey.PublicKey()
		if perr != nil {
			return nil, npErr("NP_TRN101", "e2ee_key is not a valid P-256 JWK")
		}
		pt, terr := svcrypto.UncompressedP256Point(pub)
		if terr != nil {
			return nil, npErr("NP_TRN101", "e2ee_key is not a valid P-256 JWK")
		}
		k, kerr := req.E2EEKey.Thumbprint()
		if kerr != nil {
			return nil, npErr("NP_TRN101", "e2ee_key thumbprint failed")
		}
		point, kid = pt, k
	}
	node, err := s.st.NodeGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_AUT201", "node is not available")
		}
		return nil, npErr("NP_SYS803", "node lookup failed")
	}
	if node.Status != "active" {
		return nil, npErr("NP_AUT201", "node is revoked")
	}
	now := s.now().Unix()
	if perr := s.st.NodeE2EEPut(ctx, store.NodeE2EE{
		NodeID: nodeID, PublicKey: point, Kid: kid, Suite: snp.E2EESuite,
		Policy: nodeState.Policy, Supported: nodeState.Supported, UpdatedAt: now,
	}, E2EEGraceSeconds); perr != nil {
		return nil, npErr("NP_SYS803", "cannot store node e2ee state")
	}
	return s.e2eeResponse(nodeState), nil
}

// PeerStates returns the negotiation operands, envelope keys and private
// keys for a Node so entry/nodev0 can apply E2EE on production endpoints
// (heartbeat) through the single snp.OpenBody / snp.SealBody choke points.
func (s *Service) PeerStates(ctx context.Context, nodeID string) (server, node snp.PeerState, keys snp.EnvelopeKeys, privs snp.EnvelopePrivateKeys, e *errors.Error) {
	row, found, e := s.nodeE2EEState(ctx, nodeID)
	if e != nil {
		return snp.PeerState{}, snp.PeerState{}, snp.EnvelopeKeys{}, snp.EnvelopePrivateKeys{}, e
	}
	server = s.effectiveServerPeerState()
	node = nodePeerState(row, found)
	keys = snp.EnvelopeKeys{
		ServerKid: s.e2eeKid, ServerKey: s.e2eePriv.PublicKey(),
	}
	privs = snp.EnvelopePrivateKeys{Server: s.e2eePriv}
	if found && row.Supported {
		keys.NodeKid = row.Kid
		if pub, perr := svcrypto.ParseUncompressedP256Point(row.PublicKey); perr == nil {
			keys.NodeKey = pub
		}
		if row.PreviousKid != "" && len(row.PreviousKey) > 0 {
			keys.NodePrevKid = row.PreviousKid
			keys.NodePrevUntil = row.PreviousKeyExpiresAt
			if prevPub, perr := svcrypto.ParseUncompressedP256Point(row.PreviousKey); perr == nil {
				keys.NodePrevKey = prevPub
			}
		}
	}
	return server, node, keys, privs, nil
}
