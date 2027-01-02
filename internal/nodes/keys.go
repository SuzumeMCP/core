package nodes

import (
	"context"
	"crypto/ecdsa"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// KeysInfo is the GET /node/v0/keys response body.
type KeysInfo struct {
	ServerKey     svcrypto.JWK  `json:"server_key"`
	NextServerKey *svcrypto.JWK `json:"next_server_key"`
}

// KeysInfo returns the active server_key and the staged next_server_key (nil
// when no rotation is staged).
func (s *Service) KeysInfo() KeysInfo {
	return KeysInfo{ServerKey: s.signer.jwk, NextServerKey: s.NextServerKey()}
}

// NodeIdentityForKey resolves the active node and its P-256 key for an
// HTTP-signature keyid (the RFC 7638 JWK thumbprint of node_key, stored in
// node_keys.jkt).
func (s *Service) NodeIdentityForKey(ctx context.Context, keyID string) (nodeID string, pub *ecdsa.PublicKey, e *errors.Error) {
	ref, err := s.st.NodeKeyByJKT(ctx, keyID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return "", nil, npErr("NP_AUT201", "keyid is not bound to an approved node")
		}
		return "", nil, npErr("NP_SYS803", "node key lookup failed")
	}
	if ref.NodeStatus != "active" || ref.KeyStatus != store.KeyStatusActive {
		return "", nil, npErr("NP_AUT201", "keyid is not an active key of an approved node")
	}
	parsed, perr := svcrypto.ParseP256SPKI(ref.PublicKey)
	if perr != nil {
		return "", nil, npErr("NP_AUT201", "node key is not a valid P-256 key")
	}
	return ref.NodeID, parsed, nil
}

// RotateNodeKey applies a dual-signed PUT /node/v0/keys after the HTTP layer
// verified sig1 with the old active node_key and sig2 with the new node_key.
// A new key identical to the old one or already bound to any node (including
// a revoked node) is rejected with 409 NP_TRN107.
func (s *Service) RotateNodeKey(ctx context.Context, nodeID, oldKeyID string, newKey svcrypto.JWK) *errors.Error {
	if err := newKey.Validate(); err != nil {
		return npErr("NP_TRN101", "node_key is not a valid P-256 JWK")
	}
	spki, serr := spkiFromJWK(newKey)
	if serr != nil {
		return npErr("NP_TRN101", "node_key is not a valid P-256 JWK")
	}
	// node_keys.key_id = 'sha256:' + hex(sha256(SPKI DER)) (plan §2.3.4, Q4 A);
	// the wire keyid / node_keys.jkt is the RFC 7638 JWK thumbprint.
	newKeyID := svcrypto.KeyIDFromSPKI(spki)
	newJKT, terr := newKey.Thumbprint()
	if terr != nil {
		return npErr("NP_TRN101", "node_key is not a valid P-256 JWK")
	}
	if newJKT == oldKeyID {
		return npErr("NP_TRN107", "new node_key must differ from the current key")
	}
	node, err := s.st.NodeGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return npErr("NP_AUT201", "node is not available")
		}
		return npErr("NP_SYS803", "node lookup failed")
	}
	if node.Status != "active" {
		return npErr("NP_AUT201", "node is revoked")
	}
	if err := s.st.NodeKeyRotate(ctx, nodeID, oldKeyID, newKeyID, newJKT, spki, s.now().Unix()); err != nil {
		if isConflict(err) {
			return npErr("NP_TRN107", "new node_key is already bound or the old key is not active")
		}
		if store.IsKind(err, store.KindNotFound) {
			return npErr("NP_AUT201", "node is not available")
		}
		return npErr("NP_SYS803", "node key rotation failed")
	}
	return nil
}
